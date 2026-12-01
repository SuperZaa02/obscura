use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use obscura_common::{
    decode_envelope, encode_envelope,
    proto::v1::{Envelope, LoginRequest, envelope::Payload},
};

fn protobuf_envelope(c: &mut Criterion) {
    let envelope = Envelope {
        protocol_version: 1,
        request_id: vec![1; 16],
        payload: Some(Payload::LoginRequest(LoginRequest {
            username: "benchmark-user".into(),
            password: "benchmark-password-not-real".into(),
        })),
    };
    let bytes = encode_envelope(&envelope);
    c.bench_function("protobuf_envelope_encode", |b| {
        b.iter(|| encode_envelope(black_box(&envelope)))
    });
    c.bench_function("protobuf_envelope_decode", |b| {
        b.iter(|| decode_envelope(black_box(&bytes), 65_536).unwrap())
    });
}

criterion_group!(benches, protobuf_envelope);
criterion_main!(benches);
