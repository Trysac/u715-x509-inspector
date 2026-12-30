fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let code = x509_inspector::cli::run(args, stdin.lock(), stdout.lock(), stderr.lock());
    std::process::exit(code);
}
