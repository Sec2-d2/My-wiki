#![forbid(unsafe_code)]

//! Oplot Wiki binary entrypoint with graceful shutdown and background worker lifecycle.

use std::net::SocketAddr;
use std::time::Duration;

use oplot_wiki::cache_redis::{jobs::ReindexWorker, RedisCache};
use oplot_wiki::config::AppConfig;
use oplot_wiki::storage_pg::PgStorage;
use oplot_wiki::{api, AppState};
use tokio::net::TcpListener;
use tokio::signal;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _ = dotenvy::dotenv();

    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .json()
        .with_target(true)
        .init();

    let config = AppConfig::from_env()?;
    let bind_addr: SocketAddr = config.bind_addr.parse()?;

    tokio::fs::create_dir_all(&config.upload_dir).await?;

    let pg = PgStorage::connect(&config.database_url).await?;
    pg.run_migrations().await?;
    info!("PostgreSQL connected and migrations applied");

    let redis = RedisCache::connect(&config.redis_url).await;
    if redis.is_available() {
        info!("Redis connected (AOF everysec cache/session/rate-limit layer)");
    } else {
        tracing::warn!("Redis unavailable at boot; running in degraded PostgreSQL-only mode for reads");
    }

    let state = AppState::new(config.clone(), pg.clone(), redis.clone());
    let worker_handle = tokio::spawn(ReindexWorker::run(pg, redis));

    let app = api::build_router(state);
    let listener = TcpListener::bind(bind_addr).await?;
    info!(%bind_addr, "Oplot Wiki listening");

    let server = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal());

    if let Err(err) = server.await {
        error!(error = %err, "HTTP server terminated with error");
        worker_handle.abort();
        return Err(err.into());
    }

    worker_handle.abort();
    let _ = tokio::time::timeout(Duration::from_secs(2), worker_handle).await;
    info!("Oplot Wiki shut down cleanly");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) = signal::unix::signal(signal::unix::SignalKind::terminate()) {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    info!("Shutdown signal received, draining in-flight requests");
}
