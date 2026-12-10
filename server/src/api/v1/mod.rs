mod cache_config;
mod get_missing_paths;
mod pins;
mod upload_path;

use axum::{
    Router,
    routing::{delete, get, patch, post, put},
};

pub(crate) fn get_router() -> Router {
    Router::new()
        .route(
            "/_api/v1/get-missing-paths",
            post(get_missing_paths::get_missing_paths),
        )
        .route("/_api/v1/upload-path", put(upload_path::upload_path))
        .route("/_api/v1/cache-config", get(cache_config::list_caches))
        .route(
            "/{cache}/attic-cache-info",
            get(cache_config::get_cache_config),
        )
        .route(
            "/_api/v1/cache-config/{cache}",
            get(cache_config::get_cache_config),
        )
        .route(
            "/_api/v1/cache-config/{cache}",
            post(cache_config::create_cache),
        )
        .route(
            "/_api/v1/cache-config/{cache}",
            patch(cache_config::configure_cache),
        )
        .route(
            "/_api/v1/cache-config/{cache}",
            delete(cache_config::destroy_cache),
        )
        .route("/_api/v1/pins/{cache}", get(pins::list_pins))
        .route(
            "/_api/v1/pins/{cache}/{name}",
            get(pins::get_pin)
                .put(pins::create_pin)
                .delete(pins::delete_pin),
        )
}
