//! Shared server types and generated, versioned Protobuf contract.

pub mod proto {
    pub mod v1 {
        include!(concat!(env!("OUT_DIR"), "/obscura.v1.rs"));
    }
}

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_REQUEST_ID_BYTES: usize = 32;
pub const MAX_RESPONSE_REQUEST_ID_BYTES: usize = 32;

use prost::Message;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("frame is empty")]
    EmptyFrame,
    #[error("frame exceeds the configured maximum")]
    FrameTooLarge,
    #[error("malformed protobuf frame")]
    Malformed,
    #[error("unsupported protocol version")]
    UnsupportedVersion,
    #[error("request ID must contain between 1 and 32 bytes")]
    InvalidRequestId,
    #[error("message envelope has no payload")]
    MissingPayload,
}

pub fn decode_envelope(
    frame: &[u8],
    max_frame_bytes: usize,
) -> Result<proto::v1::Envelope, ProtocolError> {
    if frame.is_empty() {
        return Err(ProtocolError::EmptyFrame);
    }
    if frame.len() > max_frame_bytes {
        return Err(ProtocolError::FrameTooLarge);
    }
    let envelope = proto::v1::Envelope::decode(frame).map_err(|_| ProtocolError::Malformed)?;
    if envelope.protocol_version != PROTOCOL_VERSION {
        return Err(ProtocolError::UnsupportedVersion);
    }
    if envelope.request_id.is_empty() || envelope.request_id.len() > MAX_REQUEST_ID_BYTES {
        return Err(ProtocolError::InvalidRequestId);
    }
    if envelope.payload.is_none() {
        return Err(ProtocolError::MissingPayload);
    }
    Ok(envelope)
}

pub fn encode_envelope(envelope: &proto::v1::Envelope) -> Vec<u8> {
    envelope.encode_to_vec()
}

#[cfg(test)]
mod tests {
    use super::{
        decode_envelope, encode_envelope,
        proto::v1::{Envelope, LoginRequest, envelope::Payload},
    };

    #[test]
    fn envelope_round_trips_as_binary_protobuf() {
        let envelope = Envelope {
            protocol_version: 1,
            request_id: vec![7; 16],
            payload: Some(Payload::LoginRequest(LoginRequest {
                username: "alice".into(),
                password: "not-a-secret-for-this-test".into(),
            })),
        };
        let bytes = encode_envelope(&envelope);
        assert!(!bytes.starts_with(b"{"));
        assert_eq!(decode_envelope(&bytes, 1024).unwrap(), envelope);
    }

    #[test]
    fn rejects_malformed_and_unsupported_frames() {
        use super::ProtocolError;
        assert_eq!(decode_envelope(&[], 100), Err(ProtocolError::EmptyFrame));
        assert_eq!(decode_envelope(&[0xff], 100), Err(ProtocolError::Malformed));
        assert_eq!(
            decode_envelope(&[0; 101], 100),
            Err(ProtocolError::FrameTooLarge)
        );

        let unsupported = Envelope {
            protocol_version: 2,
            request_id: vec![1],
            payload: Some(Payload::LoginRequest(LoginRequest {
                username: "a".into(),
                password: "b".into(),
            })),
        };
        assert_eq!(
            decode_envelope(&encode_envelope(&unsupported), 100),
            Err(ProtocolError::UnsupportedVersion)
        );
    }

    #[test]
    fn validates_request_id_and_payload_presence() {
        use super::ProtocolError;
        let empty_id = Envelope {
            protocol_version: 1,
            request_id: vec![],
            payload: Some(Payload::LoginRequest(LoginRequest {
                username: "u".into(),
                password: "p".into(),
            })),
        };
        assert_eq!(
            decode_envelope(&encode_envelope(&empty_id), 100),
            Err(ProtocolError::InvalidRequestId)
        );
        let no_payload = Envelope {
            protocol_version: 1,
            request_id: vec![1],
            payload: None,
        };
        assert_eq!(
            decode_envelope(&encode_envelope(&no_payload), 100),
            Err(ProtocolError::MissingPayload)
        );
    }
}
