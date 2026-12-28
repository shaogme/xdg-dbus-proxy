use std::{
    collections::VecDeque,
    io::{Error, ErrorKind, Result},
    mem::take,
    time::Instant,
};

use crate::filter::shared::BUS_NAME;
use dbus_wire::{BodyError, BodyValue, ByteOrder, Header, MessageBuilder, MessageKind};
use proxy_policy::SharedOwnerTracker;

#[cfg(test)]
use dbus_wire::{Frame, MAX_MESSAGE_BYTES};

const NAME_OWNER_MATCH_RULE: &str = "type='signal',sender='org.freedesktop.DBus',interface='org.freedesktop.DBus',member='NameOwnerChanged'";
const NAME_HAS_NO_OWNER_ERROR: &str = "org.freedesktop.DBus.Error.NameHasNoOwner";

#[derive(Default)]
pub(super) struct OwnerSnapshot {
    active: bool,
    deadline: Option<Instant>,
    names: Vec<(String, String)>,
    pending_queries: VecDeque<String>,
}

impl OwnerSnapshot {
    pub(super) fn claim(&mut self, active: bool) {
        self.active = active;
        if !active {
            self.deadline = None;
        }
    }

    pub(super) fn is_active(&self) -> bool {
        self.active
    }

    pub(super) fn set_deadline(&mut self, deadline: Instant) {
        self.deadline = Some(deadline);
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    pub(super) fn clear_deadline(&mut self) {
        self.deadline = None;
    }

    pub(super) fn fail(&mut self, owners: &SharedOwnerTracker) {
        self.pending_queries.clear();
        self.names.clear();
        self.active = false;
        self.deadline = None;
        owners.finish_snapshot(false);
    }

    pub(super) fn load_names(
        &mut self,
        header: &Header,
        body: &[u8],
        maximum_names: usize,
    ) -> Result<()> {
        let names = header
            .decode_body_string_array_limited(body, maximum_names)
            .map_err(|error| match error {
                BodyError::LimitExceeded => {
                    Error::new(ErrorKind::OutOfMemory, "backend name limit exceeded")
                }
                _ => Error::new(ErrorKind::InvalidData, "invalid owner list reply"),
            })?;
        self.names.clear();
        self.pending_queries.clear();
        for name in names {
            if !Header::is_valid_bus_name(&name) {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "invalid name in owner list",
                ));
            }
            if Header::is_valid_unique_name(&name) {
                self.names.push((name.clone(), name));
            } else {
                self.pending_queries.push_back(name);
            }
        }
        Ok(())
    }

    pub(super) fn record_owner_reply(
        &mut self,
        name: String,
        header: &Header,
        body: &[u8],
    ) -> Result<()> {
        if header.kind() == MessageKind::Error
            && header.error_name() == Some(NAME_HAS_NO_OWNER_ERROR)
        {
            return Ok(());
        }
        if header.kind() != MessageKind::MethodReturn || header.signature() != "s" {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "invalid owner query reply",
            ));
        }
        let owner = header
            .decode_body_arguments(body, &[0])
            .ok()
            .and_then(|mut values| values.pop());
        let Some(BodyValue::String(owner)) = owner else {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "invalid owner query reply",
            ));
        };
        if !Header::is_valid_unique_name(&owner) {
            if name == BUS_NAME && owner == BUS_NAME {
                return Ok(());
            }
            return Err(Error::new(
                ErrorKind::InvalidData,
                "invalid owner unique name",
            ));
        }
        self.names.push((name, owner));
        Ok(())
    }

    pub(super) fn pop_next_query(&mut self) -> Option<String> {
        self.pending_queries.pop_front()
    }

    pub(super) fn finish(&mut self, owners: &SharedOwnerTracker) -> Result<()> {
        self.pending_queries.clear();
        if owners.apply_snapshot(take(&mut self.names)).is_err() {
            owners.finish_snapshot(false);
            self.deadline = None;
            self.active = false;
            return Err(Error::new(
                ErrorKind::InvalidData,
                "cannot apply owner snapshot",
            ));
        }
        owners.finish_snapshot(true);
        self.active = false;
        self.deadline = None;
        Ok(())
    }

    pub(super) fn owner_match_rule() -> &'static str {
        NAME_OWNER_MATCH_RULE
    }

    pub(super) fn owner_match_call(serial: u32, order: ByteOrder) -> Result<Vec<u8>> {
        let body = MessageBuilder::encode_string(Self::owner_match_rule(), order)
            .map_err(|_| Error::new(ErrorKind::InvalidData, "cannot encode owner match rule"))?;
        MessageBuilder::new(MessageKind::MethodCall, serial, order)
            .path("/org/freedesktop/DBus")
            .interface(BUS_NAME)
            .member("AddMatch")
            .destination(BUS_NAME)
            .signature("s")
            .body(body)
            .build()
            .map_err(|_| Error::new(ErrorKind::InvalidData, "cannot build owner match call"))
    }

    pub(super) fn owner_list_call(serial: u32, order: ByteOrder) -> Result<Vec<u8>> {
        MessageBuilder::new(MessageKind::MethodCall, serial, order)
            .path("/org/freedesktop/DBus")
            .interface(BUS_NAME)
            .member("ListNames")
            .destination(BUS_NAME)
            .build()
            .map_err(|_| Error::new(ErrorKind::InvalidData, "cannot build owner list call"))
    }

    pub(super) fn owner_query_call(serial: u32, name: &str, order: ByteOrder) -> Result<Vec<u8>> {
        let body = MessageBuilder::encode_string(name, order)
            .map_err(|_| Error::new(ErrorKind::InvalidData, "cannot encode owner query"))?;
        MessageBuilder::new(MessageKind::MethodCall, serial, order)
            .path("/org/freedesktop/DBus")
            .interface(BUS_NAME)
            .member("GetNameOwner")
            .destination(BUS_NAME)
            .signature("s")
            .body(body)
            .build()
            .map_err(|_| Error::new(ErrorKind::InvalidData, "cannot build owner query"))
    }
}

#[cfg(test)]
#[test]
fn owner_snapshot_accepts_bus_name_as_its_reserved_owner() {
    let body = MessageBuilder::encode_string(BUS_NAME, ByteOrder::Little).unwrap();
    let bytes = MessageBuilder::new(MessageKind::MethodReturn, 1, ByteOrder::Little)
        .reply_serial(1)
        .signature("s")
        .body(body)
        .build()
        .unwrap();
    let frame = Frame::parse(bytes, MAX_MESSAGE_BYTES).unwrap();
    let body = &frame.bytes()[frame.header().header_len()..];
    let mut snapshot = OwnerSnapshot::default();

    snapshot
        .record_owner_reply(BUS_NAME.to_owned(), frame.header(), body)
        .unwrap();

    assert!(snapshot.names.is_empty());
}

#[cfg(test)]
#[test]
fn owner_snapshot_rejects_non_unique_owners_for_other_names() {
    let body = MessageBuilder::encode_string("org.example.Service", ByteOrder::Little).unwrap();
    let bytes = MessageBuilder::new(MessageKind::MethodReturn, 1, ByteOrder::Little)
        .reply_serial(1)
        .signature("s")
        .body(body)
        .build()
        .unwrap();
    let frame = Frame::parse(bytes, MAX_MESSAGE_BYTES).unwrap();
    let body = &frame.bytes()[frame.header().header_len()..];
    let mut snapshot = OwnerSnapshot::default();

    let error = snapshot
        .record_owner_reply("org.example.Service".to_owned(), frame.header(), body)
        .unwrap_err();

    assert_eq!(error.kind(), ErrorKind::InvalidData);
}

#[cfg(test)]
#[test]
fn owner_snapshot_only_ignores_name_has_no_owner_errors() {
    let mut no_owner_snapshot = OwnerSnapshot::default();
    let no_owner_error = MessageBuilder::new(MessageKind::Error, 1, ByteOrder::Little)
        .error_name(NAME_HAS_NO_OWNER_ERROR)
        .reply_serial(1)
        .build()
        .unwrap();
    let no_owner_frame = Frame::parse(no_owner_error, MAX_MESSAGE_BYTES).unwrap();
    no_owner_snapshot
        .record_owner_reply(
            String::from("org.example.Service"),
            no_owner_frame.header(),
            &no_owner_frame.bytes()[no_owner_frame.header().header_len()..],
        )
        .unwrap();
    assert!(no_owner_snapshot.names.is_empty());

    let mut failed_snapshot = OwnerSnapshot::default();
    let unexpected_error = MessageBuilder::new(MessageKind::Error, 2, ByteOrder::Little)
        .error_name("org.freedesktop.DBus.Error.AccessDenied")
        .reply_serial(2)
        .build()
        .unwrap();
    let unexpected_frame = Frame::parse(unexpected_error, MAX_MESSAGE_BYTES).unwrap();
    let error = failed_snapshot
        .record_owner_reply(
            String::from("org.example.Service"),
            unexpected_frame.header(),
            &unexpected_frame.bytes()[unexpected_frame.header().header_len()..],
        )
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidData);
}
