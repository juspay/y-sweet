use colored::Colorize;
use std::net::SocketAddr;
use url::Url;

pub fn print_server_url(url_prefix: Option<&Url>, addr: SocketAddr) {
    let url = if let Some(url_prefix) = url_prefix {
        url_prefix.clone()
    } else {
        Url::parse(&format!("ys://{}", addr)).unwrap()
    };

    let token = url.to_string();

    // Note: we need to change the scheme in string form, because changing the scheme of
    // certain Url objects is an error (https://docs.rs/url/latest/url/struct.Url.html#method.set_scheme).
    let token = if let Some(rest) = token.strip_prefix("http://") {
        format!("ys://{}", rest)
    } else if let Some(rest) = token.strip_prefix("https://") {
        format!("yss://{}", rest)
    } else {
        token
    };

    println!("Use the following connection string to connect to y-sweet:");
    println!();
    println!("   {}", token.bright_purple());
    println!();
    println!("For example, the y-sweet examples expect this connection string as an environment variable:");
    println!();
    println!("    cd examples/nextjs");
    println!(
        "    CONNECTION_STRING={} npm run dev",
        token.bright_purple()
    );
    println!();
}
