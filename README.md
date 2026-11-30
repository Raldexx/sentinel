# Sentinel

> **Know Your Security.**

Web uygulamalarının temel güvenlik yapılandırmasını analiz eden ve **ne eksik, neden önemli, nasıl düzeltilir** sorularını yanıtlayan modüler bir Rust CLI aracı.

**Durum:** v0.1.0 (iskelet). Gerçek kontroller v0.2.0'da geliyor.

## Kullanım

```bash
cargo run -- scan https://example.com
cargo run -- --help
```

Ayrıntılı log için:

```bash
RUST_LOG=debug cargo run -- scan https://example.com
```

## Etik

Sentinel'i **yalnızca sahibi olduğun veya açıkça test izni aldığın** sistemlerde kullan. Yetkisiz tarama yapma.

## Geliştirme

```bash
cargo test
cargo clippy --all-targets
cargo fmt
```

Yol haritası için `Sentinel.md` dosyasına bak.

## Lisans

MIT
