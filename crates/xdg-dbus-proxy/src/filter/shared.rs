use std::{
    io::{Error, ErrorKind, Result},
    os::fd::{AsFd, OwnedFd},
    result::Result as StdResult,
};

use dbus_wire::{
    BodyValue, ByteOrder, Frame, FrameError, Header, MatchRule, MessageBuilder, MessageKind,
};
use proxy_policy::Router;
use proxy_transport::{FrameDestination, OutboundFrame};

pub(super) const BUS_NAME: &str = "org.freedesktop.DBus";
pub(super) const BUS_ERROR_ACCESS_DENIED: &str = "org.freedesktop.DBus.Error.AccessDenied";
pub(super) const BUS_ERROR_LIMITS_EXCEEDED: &str = "org.freedesktop.DBus.Error.LimitsExceeded";

pub(super) struct FrameTools;

impl FrameTools {
    pub(super) fn duplicate_descriptors(descriptors: &[OwnedFd]) -> Result<Vec<OwnedFd>> {
        descriptors
            .iter()
            .map(|descriptor| {
                descriptor.as_fd().try_clone_to_owned().map_err(|error| {
                    Error::new(error.kind(), "cannot duplicate a broadcast descriptor")
                })
            })
            .collect()
    }

    pub(super) fn frame_body(frame: &Frame) -> &[u8] {
        &frame.bytes()[frame.header().header_len()..]
    }

    pub(super) fn expect_reply(
        frame: Frame,
        serial: u32,
        maximum_message_bytes: usize,
    ) -> Result<Frame> {
        let flags = frame.header().flags() & !1;
        let builder = MessageBuilder::from_header(frame.header(), Self::frame_body(&frame))
            .map_err(|_| Error::new(ErrorKind::InvalidData, "cannot prepare match transaction"))?;
        let bytes =
            builder.flags(flags).serial(serial).build().map_err(|_| {
                Error::new(ErrorKind::InvalidData, "cannot prepare match transaction")
            })?;
        Frame::parse(bytes, maximum_message_bytes).map_err(Self::frame_error)
    }

    pub(super) fn match_change_call(
        serial: u32,
        byte_order: ByteOrder,
        member: &str,
        rule: &str,
        maximum_message_bytes: usize,
    ) -> Result<Frame> {
        let body = MessageBuilder::encode_string(rule, byte_order)
            .map_err(|_| Error::new(ErrorKind::InvalidData, "cannot encode match compensation"))?;
        let bytes = MessageBuilder::new(MessageKind::MethodCall, serial, byte_order)
            .path("/org/freedesktop/DBus")
            .interface("org.freedesktop.DBus")
            .member(member)
            .destination(BUS_NAME)
            .signature("s")
            .body(body)
            .build()
            .map_err(|_| Error::new(ErrorKind::InvalidData, "cannot encode match compensation"))?;
        Frame::parse(bytes, maximum_message_bytes).map_err(Self::frame_error)
    }

    pub(super) fn rewrite_management_arguments(
        frame: Frame,
        member: &str,
        first_string: Option<&str>,
        router: &Router,
    ) -> StdResult<Frame, ()> {
        if matches!(member, "AddMatch" | "RemoveMatch") {
            let source = first_string.ok_or(())?;
            let mut rule = MatchRule::parse(source).map_err(|_| ())?;
            rule.rewrite_alias_names(|name| {
                router
                    .alias_target_for(name)
                    .map(|target| target.destination.clone())
            });
            let encoded =
                MessageBuilder::encode_string(&rule.to_wire_string(), frame.header().byte_order())
                    .map_err(|_| ())?;
            return Self::replace_frame_body(frame, encoded).map_err(|_| ());
        }
        if !matches!(
            member,
            "GetNameOwner"
                | "NameHasOwner"
                | "GetConnectionUnixProcessID"
                | "GetConnectionUnixUser"
                | "GetConnectionCredentials"
                | "GetConnectionSELinuxSecurityContext"
                | "GetAdtAuditSessionData"
                | "RequestName"
                | "ReleaseName"
                | "ListQueuedOwners"
                | "StartServiceByName"
        ) {
            return Ok(frame);
        }
        let Some(name) = first_string else {
            return Err(());
        };
        let Some(target) = router.alias_target_for(name) else {
            return Ok(frame);
        };
        let order = frame.header().byte_order();
        let encoded = if matches!(member, "RequestName" | "StartServiceByName") {
            let values = frame
                .header()
                .decode_body_arguments(Self::frame_body(&frame), &[0, 1])
                .map_err(|_| ())?;
            let Some(BodyValue::Uint32(flags)) = values.get(1) else {
                return Err(());
            };
            let mut encoded =
                MessageBuilder::encode_string(&target.destination, order).map_err(|_| ())?;
            while encoded.len() % 4 != 0 {
                encoded.push(0);
            }
            match order {
                ByteOrder::Little => encoded.extend_from_slice(&flags.to_le_bytes()),
                ByteOrder::Big => encoded.extend_from_slice(&flags.to_be_bytes()),
            }
            encoded
        } else {
            MessageBuilder::encode_string(&target.destination, order).map_err(|_| ())?
        };
        Self::replace_frame_body(frame, encoded).map_err(|_| ())
    }

    pub(super) fn replace_frame_body(frame: Frame, body: Vec<u8>) -> Result<Frame> {
        frame.rewrite_body(body).map_err(Self::frame_rewrite_error)
    }

    pub(super) fn encode_body_strings(values: &[String], order: ByteOrder) -> Result<Vec<u8>> {
        let mut body = Vec::new();
        for value in values {
            while body.len() % 4 != 0 {
                body.push(0);
            }
            body.extend(
                MessageBuilder::encode_string(value, order)
                    .map_err(|_| Error::new(ErrorKind::InvalidData, "cannot encode string body"))?,
            );
        }
        Ok(body)
    }

    pub(super) fn is_bus_management_call(header: &Header) -> bool {
        header.kind() == MessageKind::MethodCall
            && header.path() == Some("/org/freedesktop/DBus")
            && header
                .interface()
                .is_none_or(|interface| interface == BUS_NAME)
            && header.destination().is_none_or(|name| name == BUS_NAME)
    }

    pub(super) fn decode_first_string(header: &Header, body: &[u8]) -> Option<String> {
        if !header.signature().starts_with('s') {
            return None;
        }
        match header
            .decode_body_arguments(body, &[0])
            .ok()?
            .into_iter()
            .next()?
        {
            BodyValue::String(value) => Some(value),
            _ => None,
        }
    }

    pub(super) fn synthetic_boolean_reply(
        request: &Header,
        value: bool,
        serial: u32,
    ) -> Result<Vec<OutboundFrame>> {
        if request.flags() & 1 != 0 {
            return Ok(Vec::new());
        }
        let body = MessageBuilder::encode_boolean(value, request.byte_order());
        let mut reply =
            MessageBuilder::new(MessageKind::MethodReturn, serial, request.byte_order())
                .reply_serial(request.serial())
                .sender(BUS_NAME)
                .signature("b")
                .body(body);
        if let Some(destination) = request.sender() {
            reply = reply.destination(destination);
        }
        let bytes = reply
            .build()
            .map_err(|_| Error::new(ErrorKind::InvalidData, "cannot build management reply"))?;
        Ok(vec![OutboundFrame::new(
            FrameDestination::Client,
            bytes,
            Vec::new(),
        )])
    }

    pub(super) fn synthetic_method_reply(
        request: &Header,
        signature: &str,
        body: Vec<u8>,
        serial: u32,
    ) -> Result<Vec<OutboundFrame>> {
        if request.flags() & 1 != 0 {
            return Ok(Vec::new());
        }
        let mut reply =
            MessageBuilder::new(MessageKind::MethodReturn, serial, request.byte_order())
                .reply_serial(request.serial())
                .signature(signature)
                .body(body);
        if let Some(destination) = request.sender() {
            reply = reply.destination(destination);
        }
        let bytes = reply
            .build()
            .map_err(|_| Error::new(ErrorKind::InvalidData, "invalid synthetic method reply"))?;
        Ok(vec![OutboundFrame::new(
            FrameDestination::Client,
            bytes,
            Vec::new(),
        )])
    }

    pub(super) fn synthetic_error(
        request: &Header,
        error_name: &str,
        message: &str,
        destination: FrameDestination,
        serial: u32,
    ) -> Result<Vec<OutboundFrame>> {
        if request.flags() & 1 != 0 {
            return Ok(Vec::new());
        }
        let body = MessageBuilder::encode_string(message, request.byte_order())
            .map_err(|_| Error::new(ErrorKind::InvalidData, "cannot encode proxy error"))?;
        let mut reply = MessageBuilder::new(MessageKind::Error, serial, request.byte_order())
            .error_name(error_name)
            .reply_serial(request.serial())
            .sender(BUS_NAME)
            .signature("s")
            .body(body);
        if let Some(sender) = request.sender() {
            reply = reply.destination(sender);
        }
        let bytes = reply
            .build()
            .map_err(|_| Error::new(ErrorKind::InvalidData, "cannot build proxy error"))?;
        Ok(vec![OutboundFrame::new(destination, bytes, Vec::new())])
    }

    pub(super) fn forward_rewritten(
        frame: Frame,
        descriptors: Vec<OwnedFd>,
        destination: FrameDestination,
        serial: u32,
        reply_serial: Option<u32>,
    ) -> Result<Vec<OutboundFrame>> {
        let mut rewritten = frame
            .rewrite_serial(serial)
            .map_err(Self::frame_rewrite_error)?;
        if let Some(reply_serial) = reply_serial {
            rewritten = rewritten
                .rewrite_reply_serial(reply_serial)
                .map_err(Self::frame_rewrite_error)?;
        }
        Ok(vec![OutboundFrame::new(
            destination,
            rewritten.into_bytes(),
            descriptors,
        )])
    }

    pub(super) fn frame_rewrite_error(error: FrameError) -> Error {
        Error::new(
            ErrorKind::InvalidData,
            format!("cannot rewrite D-Bus message: {error:?}"),
        )
    }

    pub(super) fn frame_error(error: FrameError) -> Error {
        Error::new(
            ErrorKind::InvalidData,
            format!("invalid D-Bus frame: {error:?}"),
        )
    }
}
