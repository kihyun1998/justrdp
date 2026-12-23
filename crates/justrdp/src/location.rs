//! The location channel (MS-RDPEL) as a sans-IO helper the host drives over the dynamic channel
//! `Microsoft::Windows::RDS::Location` (ADR-0018), which tells the server where the client device
//! is.
//!
//! **Nothing is sent unless the host opts in**, by registering
//! [`CHANNEL_NAME`](justrdp_pdu::location::CHANNEL_NAME) in
//! [`SessionConfig::dynamic_channels`](crate::SessionConfig::dynamic_channels); a host that cannot
//! supply a location should not register it (3.3.3). Finding the position, and asking the user
//! for consent, are the host's.
//!
//! The host feeds each message on the channel to [`LocationRedirection::process`] and sends every
//! [`LocationEvent::Send`] back on it. After [`LocationEvent::Ready`] it hands each position to
//! [`LocationRedirection::update`], which returns the message that carries it, always the whole
//! position. One helper serves one opening of the channel. Malformed and unexpected messages are
//! ignored, as 3.1.5.1 asks, and no position is ever logged.

use justrdp_pdu::EncodeError;
use justrdp_pdu::location::{self as pdu, PROTOCOL_VERSION_100, PROTOCOL_VERSION_200, ServerPdu};
pub use justrdp_pdu::location::{LocationSource, Position, PositionDetails};

/// What processing one location message produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocationEvent {
    /// A message to send on the location channel.
    Send(Vec<u8>),
    /// The server takes positions from here on, once the messages before this event are sent.
    Ready {
        /// Whether it takes [`Position::details`], as a version 2 server does.
        /// [`LocationRedirection::update`] leaves them out for one that does not.
        takes_details: bool,
    },
}

/// Why [`LocationRedirection::update`] returned no message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocationError {
    /// The server has not said it is ready: no [`LocationEvent::Ready`] yet.
    NotReady,
    /// The position holds a number the channel cannot carry. The error names the field and not
    /// its value.
    Position(EncodeError),
}

impl core::fmt::Display for LocationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            LocationError::NotReady => write!(f, "the server is not ready for a location"),
            LocationError::Position(error) => write!(f, "the position cannot be sent: {error}"),
        }
    }
}

impl core::error::Error for LocationError {}

/// The location protocol state.
#[derive(Debug, Clone, Default)]
pub struct LocationRedirection {
    takes_details: Option<bool>,
}

impl LocationRedirection {
    /// A helper waiting for the server's Server Ready PDU.
    pub fn new() -> Self {
        Self::default()
    }

    /// Consume one whole message from the location channel.
    pub fn process(&mut self, message: &[u8]) -> Vec<LocationEvent> {
        match (ServerPdu::decode(message), self.takes_details) {
            (Ok(ServerPdu::Ready { protocol_version }), None) => {
                let takes_details = protocol_version >= PROTOCOL_VERSION_200;
                let version = if takes_details {
                    PROTOCOL_VERSION_200
                } else {
                    PROTOCOL_VERSION_100
                };
                tracing::debug!(
                    target: "rdp_location",
                    server_version = protocol_version,
                    client_version = version,
                    "location server ready"
                );
                self.takes_details = Some(takes_details);
                vec![
                    LocationEvent::Send(pdu::encode_client_ready(version)),
                    LocationEvent::Ready { takes_details },
                ]
            }
            (Ok(pdu), _) => {
                tracing::debug!(target: "rdp_location", ?pdu, "unexpected location PDU ignored");
                Vec::new()
            }
            (Err(error), _) => {
                tracing::warn!(target: "rdp_location", %error, "malformed location PDU ignored");
                Vec::new()
            }
        }
    }

    /// The message that tells the server the device is at `position`.
    /// [`Position::details`] are left out for a server that does not take them.
    ///
    /// The returned bytes hold the position: a host that logs them logs where the device is.
    pub fn update(&self, position: &Position) -> Result<Vec<u8>, LocationError> {
        let takes_details = self.takes_details.ok_or(LocationError::NotReady)?;
        let position = Position {
            details: position.details.filter(|_| takes_details),
            ..*position
        };
        pdu::encode_base_location3d(&position).map_err(LocationError::Position)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use justrdp_pdu::location::{PDUTYPE_CLIENT_READY, encode_base_location3d};

    fn server_ready(version: u32) -> Vec<u8> {
        let mut message = vec![0x01, 0x00, 0x0a, 0x00, 0x00, 0x00];
        message.extend_from_slice(&version.to_le_bytes());
        message
    }

    fn client_ready(version: u32) -> Vec<u8> {
        let mut message = vec![0x02, 0x00, 0x0e, 0x00, 0x00, 0x00];
        message.extend_from_slice(&version.to_le_bytes());
        message.extend_from_slice(&[0; 4]);
        message
    }

    const POINT_NEMO: Position = Position {
        latitude: -48.8767,
        longitude: -123.3933,
        altitude: 1234,
        details: None,
    };

    const MOVING: Position = Position {
        details: Some(PositionDetails {
            speed: 1.5,
            heading: 270.0,
            horizontal_accuracy: 25.0,
            source: LocationSource::Gnss,
        }),
        ..POINT_NEMO
    };

    #[test]
    fn a_ready_server_is_answered_in_the_version_both_speak() {
        for (server, client, takes_details) in [
            (0x0001_0000, 0x0001_0000, false),
            (0x0002_0000, 0x0002_0000, true),
            (0, 0x0001_0000, false),
            (0x0001_FFFF, 0x0001_0000, false),
            (0x0003_0000, 0x0002_0000, true),
        ] {
            assert_eq!(
                LocationRedirection::new().process(&server_ready(server)),
                [
                    LocationEvent::Send(client_ready(client)),
                    LocationEvent::Ready { takes_details },
                ],
                "{server:#x}"
            );
        }
    }

    #[test]
    fn no_position_goes_out_before_the_server_is_ready() {
        let mut location = LocationRedirection::new();
        assert_eq!(location.update(&POINT_NEMO), Err(LocationError::NotReady));
        location.process(&server_ready(0x0002_0000));
        assert_eq!(
            location.update(&POINT_NEMO),
            Ok(encode_base_location3d(&POINT_NEMO).unwrap())
        );
    }

    #[test]
    fn the_details_go_to_a_version_2_server_only() {
        for (version, sent) in [(0x0001_0000, POINT_NEMO), (0x0002_0000, MOVING)] {
            let mut location = LocationRedirection::new();
            location.process(&server_ready(version));
            assert_eq!(
                location.update(&MOVING),
                Ok(encode_base_location3d(&sent).unwrap()),
                "{version:#x}"
            );
        }
    }

    #[test]
    fn a_position_the_channel_cannot_carry_is_refused_without_its_value() {
        let mut location = LocationRedirection::new();
        location.process(&server_ready(0x0002_0000));
        let error = location
            .update(&Position {
                latitude: 91.25,
                ..POINT_NEMO
            })
            .unwrap_err();
        assert!(matches!(
            error,
            LocationError::Position(EncodeError::InvalidField {
                field: "latitude",
                ..
            })
        ));
        assert!(!format!("{error} {error:?}").contains("91"));
    }

    #[test]
    fn an_unexpected_or_malformed_message_changes_nothing() {
        let mut inconsistent = server_ready(0x0002_0000);
        inconsistent[2] = 0x0b;
        let unknown = [&PDUTYPE_CLIENT_READY.to_le_bytes()[..], &[6, 0, 0, 0]].concat();
        let mut location = LocationRedirection::new();
        for message in [&[][..], &inconsistent, &unknown] {
            assert_eq!(location.process(message), [], "{message:02x?}");
            assert_eq!(location.update(&POINT_NEMO), Err(LocationError::NotReady));
        }
        assert_eq!(location.process(&server_ready(0x0002_0000)).len(), 2);
        assert_eq!(location.process(&server_ready(0x0001_0000)), []);
        assert_eq!(
            location.update(&MOVING),
            Ok(encode_base_location3d(&MOVING).unwrap())
        );
    }
}
