mod auth;
mod fd_bundle;
mod frame;
mod header;
mod match_rule;
mod message_builder;

pub use {
    auth::{AuthAction, AuthMachine, AuthPhase},
    fd_bundle::{FdAssociationError, FdBundle, FrameFdSet},
    frame::{Frame, FrameDecoder, FrameError},
    header::{
        BodyError, BodyValue, ByteOrder, Header, HeaderError, MAX_MESSAGE_BYTES, MessageKind,
    },
    match_rule::{MAX_MATCH_RULE_BYTES, MatchArgument, MatchMessage, MatchRule, MatchRuleError},
    message_builder::{MessageBuildError, MessageBuilder},
};

use std::{
    error::Error as StdError,
    fmt::{Display, Formatter, Result as FmtResult},
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WireError {
    InvalidState,
    InvalidAscii,
    LineTooLong,
    BufferTooLarge,
    InvalidCommand,
}

impl Display for WireError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> FmtResult {
        write!(formatter, "wire error: {self:?}")
    }
}

impl StdError for WireError {}
