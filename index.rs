// Vercel Rust (native runtime) entrypoint.
// Tất cả logic nằm trong lib `godmode` (src/lib.rs).
use godmode::routes::dispatch;
use vercel_runtime::{run, service_fn, ResponseBody, Error, Request, Response};

async fn handler(req: Request) -> Result<Response<ResponseBody>, Error> {
    Ok(dispatch(req).await)
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    run(service_fn(handler)).await
}
