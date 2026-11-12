//! HTTP requests through Nocturne's HTTP client, the C library's `http.h` (HTTP/1.1 and HTTP/2
//! over its TLS). One request runs on one thread from its start to its end, and the requests of
//! many threads share the client's connections, HTTP/2 multiplexing them. [`Client::request`]
//! therefore hands each request to a worker thread of the [`Client`], starting one when every
//! worker is busy.

use std::collections::VecDeque;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::str::FromStr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use futures::channel::oneshot;
use portable_atomic::AtomicI64;
use tracing::debug;
use url::Url;

use crate::util::network::http::{HandleConfiguration, HttpTimeout};

type Response = http::Response<Vec<u8>>;
type Request = http::Request<Vec<u8>>;
type HttpResult<T> = std::result::Result<T, Error>;

/// Fetch's bound on the redirects one request follows ("If request's redirect count is 20, then
/// return a network error", HTTP-redirect fetch).
const REDIRECT_LIMIT: usize = 20;

#[derive(Debug, Clone, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("{message}")]
    Transport { failure: Failure, message: String },

    #[error(
        "transfer too slow: failed to transfer more than {low_speed_limit} bytes in {}s (transferred {transferred} bytes)",
        timeout_dur.as_secs()
    )]
    TooSlow {
        low_speed_limit: u32,
        timeout_dur: Duration,
        transferred: u64,
    },

    #[error("failed to convert header value of `{name}` to string: {bytes:?}")]
    BadHeader { name: String, bytes: Vec<u8> },

    #[error("`{url}` redirected more than {REDIRECT_LIMIT} times")]
    TooManyRedirects { url: String },

    #[error("`{url}` redirected to `{location}`, which is not an http or https URL")]
    BadRedirect { url: String, location: String },
}

/// What failed, as the system's HTTP client reports it (`enum http_error_kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    NameNotFound,
    NameLookup,
    Connect,
    Timeout,
    Reset,
    Protocol,
    Certificate,
    Cancelled,
    OutOfMemory,
    Io,
    /// The server refused the request before acting on it.
    Unprocessed,
}

impl Failure {
    fn of(kind: libc::http_error_kind) -> Failure {
        match kind {
            libc::HTTP_ERR_DNS_NOT_FOUND => Failure::NameNotFound,
            libc::HTTP_ERR_DNS_TEMP => Failure::NameLookup,
            libc::HTTP_ERR_CONNECT => Failure::Connect,
            libc::HTTP_ERR_TIMEOUT => Failure::Timeout,
            libc::HTTP_ERR_RESET => Failure::Reset,
            libc::HTTP_ERR_PROTOCOL => Failure::Protocol,
            libc::HTTP_ERR_TLS_VERIFY => Failure::Certificate,
            libc::HTTP_ERR_CANCELLED => Failure::Cancelled,
            libc::HTTP_ERR_NO_MEMORY => Failure::OutOfMemory,
            libc::HTTP_ERR_UNPROCESSED => Failure::Unprocessed,
            _ => Failure::Io,
        }
    }
}

impl Error {
    /// Whether the same request may succeed when it is made again.
    pub fn is_spurious(&self) -> bool {
        match self {
            Error::Transport { failure, .. } => matches!(
                failure,
                Failure::NameLookup
                    | Failure::Connect
                    | Failure::Timeout
                    | Failure::Reset
                    | Failure::Io
                    | Failure::Unprocessed
            ),
            Error::TooSlow { .. } => true,
            Error::BadHeader { .. } | Error::TooManyRedirects { .. } | Error::BadRedirect { .. } => {
                false
            }
        }
    }
}

/// HTTP client. Its worker threads start as requests come and end with it.
pub struct Client {
    settings: Arc<Settings>,
    shared: Arc<Shared>,
    workers: Mutex<Vec<JoinHandle<()>>>,
}

struct Settings {
    useragent: String,
    timeout: HttpTimeout,
    verbose: bool,
    /// Bytes still to come across the transfers in progress.
    dl_remaining: AtomicI64,
}

struct Job {
    request: Request,
    sender: oneshot::Sender<HttpResult<Response>>,
}

#[derive(Default)]
struct Queue {
    jobs: VecDeque<Job>,
    /// Workers waiting for a job.
    idle: usize,
    closing: bool,
}

#[derive(Default)]
struct Shared {
    queue: Mutex<Queue>,
    work: Condvar,
}

impl Client {
    pub fn new(handle_config: HandleConfiguration) -> Client {
        Client {
            settings: Arc::new(Settings {
                useragent: handle_config.useragent,
                timeout: handle_config.timeout,
                verbose: handle_config.verbose,
                dl_remaining: AtomicI64::new(0),
            }),
            shared: Arc::default(),
            workers: Mutex::default(),
        }
    }

    /// Perform a blocking HTTP request using this client.
    /// Does not start an async executor.
    pub fn request_blocking(&self, request: Request) -> HttpResult<Response> {
        perform(&self.settings, request)
    }

    /// Perform an HTTP request using this client.
    pub async fn request(&self, request: Request) -> HttpResult<Response> {
        let (sender, receiver) = oneshot::channel();
        let mut queue = self.shared.queue.lock().unwrap();
        queue.jobs.push_back(Job { request, sender });
        if queue.jobs.len() > queue.idle {
            let settings = self.settings.clone();
            let shared = self.shared.clone();
            let worker = std::thread::spawn(move || work(&settings, &shared));
            self.workers.lock().unwrap().push(worker);
        } else {
            self.shared.work.notify_one();
        }
        drop(queue);
        receiver.await.unwrap()
    }

    /// Returns the number pending bytes across all active transfers.
    pub fn bytes_pending(&self) -> u64 {
        self.settings
            .dl_remaining
            .load(Ordering::Acquire)
            .try_into()
            .unwrap_or(0)
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.shared.queue.lock().unwrap().closing = true;
        self.shared.work.notify_all();
        for worker in self.workers.get_mut().unwrap().drain(..) {
            let _ = worker.join();
        }
    }
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("http_async::Client").finish()
    }
}

/// A worker: takes the queue's jobs until the client closes.
fn work(settings: &Settings, shared: &Shared) {
    let mut queue = shared.queue.lock().unwrap();
    loop {
        if let Some(job) = queue.jobs.pop_front() {
            drop(queue);
            let _ = job.sender.send(perform(settings, job.request));
            queue = shared.queue.lock().unwrap();
        } else if queue.closing {
            return;
        } else {
            queue.idle += 1;
            queue = shared.work.wait(queue).unwrap();
            queue.idle -= 1;
        }
    }
}

/// The request, following redirects as Fetch's HTTP-redirect fetch does.
fn perform(settings: &Settings, request: Request) -> HttpResult<Response> {
    let (mut parts, mut body) = request.into_parts();
    let mut url = parts.uri.to_string();
    for _ in 0..=REDIRECT_LIMIT {
        let mut response = exchange(settings, &parts.method, &url, &parts.headers, &body)?;
        let status = response.status().as_u16();
        let location = response
            .headers()
            .get(http::header::LOCATION)
            .and_then(|l| l.to_str().ok());
        let (true, Some(location)) = (matches!(status, 301 | 302 | 303 | 307 | 308), location)
        else {
            response.extensions_mut().insert(Extensions {
                effective_url: Some(url),
            });
            return Ok(response);
        };
        let bad = || Error::BadRedirect {
            url: url.clone(),
            location: location.to_string(),
        };
        let current = Url::parse(&url).map_err(|_| bad())?;
        let next = current.join(location).map_err(|_| bad())?;
        if !matches!(next.scheme(), "http" | "https") {
            return Err(bad());
        }
        // A POST that 301 or 302 answered, and anything but GET or HEAD that 303 answered, goes
        // on as a GET without its body (HTTP-redirect fetch, step 12).
        let post = parts.method == http::Method::POST;
        let get_or_head = parts.method == http::Method::GET || parts.method == http::Method::HEAD;
        if (matches!(status, 301 | 302) && post) || (status == 303 && !get_or_head) {
            parts.method = http::Method::GET;
            body = Vec::new();
            for name in [
                http::header::CONTENT_ENCODING,
                http::header::CONTENT_LANGUAGE,
                http::header::CONTENT_LOCATION,
                http::header::CONTENT_TYPE,
            ] {
                parts.headers.remove(name);
            }
        }
        // Credentials go only to the origin they were given for (step 13).
        if current.origin() != next.origin() {
            parts.headers.remove(http::header::AUTHORIZATION);
            parts.headers.remove(http::header::COOKIE);
        }
        url = next.into();
    }
    Err(Error::TooManyRedirects { url })
}

/// What one exchange keeps while the system's client runs it.
struct Progress<'a> {
    settings: &'a Settings,
    body: Vec<u8>,
    /// What this exchange adds to `Settings::dl_remaining`.
    remaining: i64,
    window_start: Instant,
    window_bytes: u64,
    too_slow: Option<Error>,
}

impl Progress<'_> {
    fn received(&mut self, n: usize) {
        let n = n as i64;
        if self.remaining > 0 {
            let taken = n.min(self.remaining);
            self.remaining -= taken;
            self.settings
                .dl_remaining
                .fetch_sub(taken, Ordering::Release);
        }
        self.window_bytes += n as u64;
    }

    /// Whether the exchange made too little progress over a whole window (as libcurl's low speed
    /// limit); a new window starts when it made enough.
    fn stalled(&mut self) -> bool {
        let timeout = &self.settings.timeout;
        if self.window_start.elapsed() < timeout.dur {
            return false;
        }
        if self.window_bytes < timeout.low_speed_limit.into() {
            self.too_slow = Some(Error::TooSlow {
                low_speed_limit: timeout.low_speed_limit,
                timeout_dur: timeout.dur,
                transferred: self.window_bytes,
            });
            return true;
        }
        self.window_start = Instant::now();
        self.window_bytes = 0;
        false
    }
}

impl Drop for Progress<'_> {
    fn drop(&mut self) {
        self.settings
            .dl_remaining
            .fetch_sub(self.remaining, Ordering::Release);
    }
}

unsafe extern "C" fn on_headers(ctx: *mut c_void, response: *const libc::http_resp) -> c_int {
    let progress = unsafe { &mut *ctx.cast::<Progress<'_>>() };
    let mut text = [0 as c_char; 32];
    let length = unsafe {
        libc::http_header(response, c"Content-Length".as_ptr(), text.as_mut_ptr(), text.len())
    };
    if !length.is_null() {
        let length = unsafe { CStr::from_ptr(length) };
        if let Some(n) = length.to_str().ok().and_then(|n| n.parse::<i64>().ok()) {
            progress.remaining = n;
            progress
                .settings
                .dl_remaining
                .fetch_add(n, Ordering::Release);
        }
    }
    0
}

unsafe extern "C" fn on_body(ctx: *mut c_void, data: *const c_char, n: usize) -> c_int {
    let progress = unsafe { &mut *ctx.cast::<Progress<'_>>() };
    progress
        .body
        .extend_from_slice(unsafe { std::slice::from_raw_parts(data.cast::<u8>(), n) });
    progress.received(n);
    if progress.stalled() { -1 } else { 0 }
}

/// One request and its response, on this thread.
fn exchange(
    settings: &Settings,
    method: &http::Method,
    url: &str,
    headers: &http::HeaderMap,
    body: &[u8],
) -> HttpResult<Response> {
    debug!(target: "network::fetch", url);
    let mut fields = String::new();
    for (name, value) in headers {
        let value = value.to_str().map_err(|_| Error::BadHeader {
            name: name.to_string(),
            bytes: value.as_bytes().to_owned(),
        })?;
        fields.push_str(&format!("{name}: {value}\r\n"));
    }
    if !headers.contains_key(http::header::USER_AGENT) {
        fields.push_str(&format!("User-Agent: {}\r\n", settings.useragent));
    }
    if !headers.contains_key(http::header::ACCEPT_ENCODING) {
        let codings = CStr::from_bytes_with_nul(libc::HTTP_ACCEPT_ENCODING).unwrap();
        fields.push_str(&format!("Accept-Encoding: {}\r\n", codings.to_str().unwrap()));
    }
    if settings.verbose {
        log_fields(">", &format!("{method} {url}\r\n{fields}"));
    }
    let text = |s: &str, what: &str| {
        CString::new(s).map_err(|_| Error::Transport {
            failure: Failure::Protocol,
            message: format!("the request's {what} holds a NUL byte"),
        })
    };
    let c_method = text(method.as_str(), "method")?;
    let c_url = text(url, "URL")?;
    let c_fields = text(&fields, "header fields")?;

    let mut progress = Progress {
        settings,
        body: Vec::new(),
        remaining: 0,
        window_start: Instant::now(),
        window_bytes: 0,
        too_slow: None,
    };
    let request = libc::http_req {
        method: c_method.as_ptr(),
        url: c_url.as_ptr(),
        headers: c_fields.as_ptr(),
        body: if body.is_empty() {
            std::ptr::null()
        } else {
            body.as_ptr().cast()
        },
        body_len: body.len(),
        timeout_ms: settings
            .timeout
            .dur
            .as_millis()
            .clamp(1, c_int::MAX as u128) as c_int,
        on_body: Some(on_body),
        ctx: (&raw mut progress).cast(),
        on_header: None,
    };
    // 交換を取り消す者は無い：速さの下限は本文のバイトが着くたびに見る（`on_body`）。限りの時間より長く何も
    // 着かなければ、client の時間の限り（`timeout_ms`）が終える。
    let hooks = libc::http_stream_hooks {
        headers: Some(on_headers),
        upload: None,
        cancel: -1,
    };
    let mut response = libc::http_resp::default();
    let mut result = libc::http_transport_result::default();
    let r = unsafe {
        libc::http_request_stream_ex(
            &request,
            &mut response,
            0,
            &hooks,
            std::ptr::null_mut(),
            std::ptr::null(),
            &mut result,
        )
    };
    let outcome = if r < 0 {
        Err(progress.too_slow.take().unwrap_or_else(|| Error::Transport {
            failure: Failure::of(result.error),
            message: unsafe { CStr::from_ptr(response.error.as_ptr()) }
                .to_string_lossy()
                .into_owned(),
        }))
    } else {
        respond(settings, &response, std::mem::take(&mut progress.body))
    };
    unsafe { libc::http_resp_free(&mut response) };
    outcome
}

/// The response the system's client received, its body already read.
fn respond(settings: &Settings, raw: &libc::http_resp, body: Vec<u8>) -> HttpResult<Response> {
    let fields = unsafe { CStr::from_ptr(libc::http_response_headers(raw)) }.to_string_lossy();
    if settings.verbose {
        log_fields("<", &format!("{}\r\n{fields}", raw.status));
    }
    let mut response = Response::new(body);
    *response.status_mut() =
        http::StatusCode::from_u16(raw.status as u16).map_err(|_| Error::Transport {
            failure: Failure::Protocol,
            message: format!("invalid HTTP status {}", raw.status),
        })?;
    for line in fields.split("\r\n") {
        if let Some((name, value)) = line.split_once(':')
            && let Ok(name) = http::HeaderName::from_str(name)
            && let Ok(value) = http::HeaderValue::from_str(value.trim())
        {
            response.headers_mut().append(name, value);
        }
    }
    Ok(response)
}

/// `http.debug`: the fields as they go and come, without credentials.
fn log_fields(prefix: &str, fields: &str) {
    for line in fields.split("\r\n").filter(|l| !l.is_empty()) {
        let name = line.split(':').next().unwrap_or("").to_ascii_lowercase();
        let line = match name.as_str() {
            "authorization" | "proxy-authorization" | "cookie" | "set-cookie" => {
                format!("{name}: [REDACTED]")
            }
            _ => line.to_string(),
        };
        debug!(target: "network", "http-debug: {prefix} {line}");
    }
}

/// Additional fields on an [`http::Response`].
#[derive(Clone)]
struct Extensions {
    effective_url: Option<String>,
}

pub trait ResponsePartsExtensions {
    fn client_ip(&self) -> Option<&str>;
    fn effective_url(&self) -> Option<&str>;
}

impl ResponsePartsExtensions for http::response::Parts {
    fn client_ip(&self) -> Option<&str> {
        None
    }

    fn effective_url(&self) -> Option<&str> {
        self.extensions
            .get::<Extensions>()
            .and_then(|extensions| extensions.effective_url.as_deref())
    }
}

impl ResponsePartsExtensions for Response {
    fn client_ip(&self) -> Option<&str> {
        None
    }

    fn effective_url(&self) -> Option<&str> {
        self.extensions()
            .get::<Extensions>()
            .and_then(|extensions| extensions.effective_url.as_deref())
    }
}
