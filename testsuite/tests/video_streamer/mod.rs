mod compact;
mod live_edge_timeline;

/// These tests only run on request (`--ignored`), so a missing library is a setup error, not a reason to pass.
fn init_xmf() {
    let path = std::env::var("DGATEWAY_LIB_XMF_PATH").expect("DGATEWAY_LIB_XMF_PATH points at the XMF library");
    // SAFETY: No initialisation or termination routine in the XMF library we should worry about for preconditions.
    unsafe { cadeau::xmf::init(&path) }.expect("load XMF");
}
