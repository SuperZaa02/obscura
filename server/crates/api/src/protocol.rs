use obscura_common::{
    PROTOCOL_VERSION, encode_envelope,
    proto::v1::{Envelope, ProtocolError, envelope::Payload},
};

pub fn error_response(request_id: Vec<u8>, code: &str, message: &str, retryable: bool) -> Vec<u8> {
    let request_id = if request_id.is_empty()
        || request_id.len() > obscura_common::MAX_RESPONSE_REQUEST_ID_BYTES
    {
        uuid::Uuid::new_v4().as_bytes().to_vec()
    } else {
        request_id
    };
    encode_envelope(&Envelope {
        protocol_version: PROTOCOL_VERSION,
        request_id,
        payload: Some(Payload::Error(ProtocolError {
            code: code.into(),
            message: message.into(),
            retryable,
        })),
    })
}

pub fn response(request_id: Vec<u8>, payload: Payload) -> Vec<u8> {
    encode_envelope(&Envelope {
        protocol_version: PROTOCOL_VERSION,
        request_id,
        payload: Some(payload),
    })
}
