fn main() {
    let r = std::panic::catch_unwind(|| {
        let v: Vec<u32> = Vec::new();
        v[3]
    });
    println!("caught {}", r.is_err());
    let names: Vec<String> = std::env::args().skip(1).collect();
    println!("{names:?}");
    std::process::exit(4);
}
