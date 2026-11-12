//! The configuration of cargo's HTTP requests on Nocturne. The system owns the connection: its
//! HTTP client verifies TLS against the system's roots, goes through the system's proxy and speaks
//! HTTP/2 to a server that offers it, so the `[http]` keys about those have nothing to set here.

use std::time::Duration;

use anyhow::bail;

use crate::CargoResult;
use crate::GlobalContext;

/// The settings of the requests of one [`super::http_async::Client`].
pub struct HandleConfiguration {
    pub useragent: String,
    pub timeout: HttpTimeout,
    pub verbose: bool,
}

impl HandleConfiguration {
    pub fn new(gctx: &GlobalContext) -> CargoResult<Self> {
        if let Some(offline_flag) = gctx.offline_flag() {
            bail!(
                "attempting to make an HTTP request, but {offline_flag} was \
                specified"
            )
        }

        let http = gctx.http_config()?;
        // Without the proxy or the roots a configuration names, requests may not reach the server
        // or may trust a different set of certificates: refuse rather than go another way.
        if let Some(proxy) = super::proxy::http_proxy(http) {
            bail!(
                "`http.proxy` ({proxy}) cannot be used on Nocturne: requests go through the \
                system's network proxy"
            )
        }
        if http.cainfo.is_some() || http.proxy_cainfo.is_some() {
            bail!(
                "`http.cainfo` cannot be used on Nocturne: the system verifies certificates \
                against its own roots"
            )
        }
        let system_owned = [
            ("http.ssl-version", http.ssl_version.is_some()),
            ("http.check-revoke", http.check_revoke.is_some()),
            ("http.multiplexing", http.multiplexing.is_some()),
        ];
        for (key, _) in system_owned.iter().filter(|(_, set)| *set) {
            gctx.shell().warn(format!(
                "`{key}` has no effect on Nocturne: the system's HTTP client decides it"
            ))?;
        }
        let useragent = if let Some(user_agent) = http.user_agent.clone() {
            user_agent
        } else {
            format!("cargo/{}", crate::version())
        };
        Ok(HandleConfiguration {
            useragent,
            timeout: HttpTimeout::new(gctx)?,
            verbose: http.debug == Some(true),
        })
    }
}

/// How long a request may make too little progress: less than `low_speed_limit` bytes in `dur`.
#[must_use]
#[derive(Clone)]
pub struct HttpTimeout {
    pub dur: Duration,
    pub low_speed_limit: u32,
}

impl HttpTimeout {
    pub fn new(gctx: &GlobalContext) -> CargoResult<HttpTimeout> {
        let http_config = gctx.http_config()?;
        let low_speed_limit = http_config.low_speed_limit.unwrap_or(10);
        let seconds = http_config
            .timeout
            .or_else(|| {
                gctx.get_env("HTTP_TIMEOUT")
                    .ok()
                    .and_then(|s| s.parse().ok())
            })
            .unwrap_or(30);
        Ok(HttpTimeout {
            dur: Duration::new(seconds, 0),
            low_speed_limit,
        })
    }
}
