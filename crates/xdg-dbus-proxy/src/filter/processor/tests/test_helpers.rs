use std::time::Duration;

use crate::logging::LogHandle;
use dbus_wire::{ByteOrder, MessageBuilder, MessageKind};
use proxy_policy::{
    AccessLevel, ActivationRule, NamePattern, NamePatternKind, PeerRegistry, Policy, Router,
    SharedOwnerTracker,
};

use super::super::{FilterProcessor, FilterProcessorOptions};

pub(super) struct ProcessorTestHelpers;

impl ProcessorTestHelpers {
    pub(super) fn default_router() -> Router {
        Router::new(
            [String::from("backend")],
            Some(String::from("backend")),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap()
    }

    pub(super) fn message_call(serial: u32, destination: &str, member: &str) -> Vec<u8> {
        MessageBuilder::new(MessageKind::MethodCall, serial, ByteOrder::Little)
            .path("/org/example/Service")
            .interface("org.example.Service")
            .member(member)
            .destination(destination)
            .build()
            .unwrap()
    }

    pub(super) fn add_match_call(serial: u32, rule: &str) -> Vec<u8> {
        Self::match_rule_call(serial, "AddMatch", rule)
    }

    pub(super) fn remove_match_call(serial: u32, rule: &str) -> Vec<u8> {
        Self::match_rule_call(serial, "RemoveMatch", rule)
    }

    pub(super) fn match_rule_call(serial: u32, member: &str, rule: &str) -> Vec<u8> {
        MessageBuilder::new(MessageKind::MethodCall, serial, ByteOrder::Little)
            .path("/org/freedesktop/DBus")
            .interface("org.freedesktop.DBus")
            .member(member)
            .destination("org.freedesktop.DBus")
            .signature("s")
            .body(MessageBuilder::encode_string(rule, ByteOrder::Little).unwrap())
            .build()
            .unwrap()
    }

    pub(super) fn management_su_call(serial: u32, member: &str, name: &str, flags: u32) -> Vec<u8> {
        let mut body = MessageBuilder::encode_string(name, ByteOrder::Little).unwrap();
        while body.len() % 4 != 0 {
            body.push(0);
        }
        body.extend_from_slice(&flags.to_le_bytes());
        MessageBuilder::new(MessageKind::MethodCall, serial, ByteOrder::Little)
            .path("/org/freedesktop/DBus")
            .interface("org.freedesktop.DBus")
            .member(member)
            .destination("org.freedesktop.DBus")
            .signature("su")
            .body(body)
            .build()
            .unwrap()
    }

    pub(super) fn management_s_call(serial: u32, member: &str, name: &str) -> Vec<u8> {
        MessageBuilder::new(MessageKind::MethodCall, serial, ByteOrder::Little)
            .path("/org/freedesktop/DBus")
            .interface("org.freedesktop.DBus")
            .member(member)
            .destination("org.freedesktop.DBus")
            .signature("s")
            .body(MessageBuilder::encode_string(name, ByteOrder::Little).unwrap())
            .build()
            .unwrap()
    }

    pub(super) fn processor_with_talk() -> FilterProcessor {
        let mut policy = Policy::new();
        policy
            .add_access(
                AccessLevel::Talk,
                NamePattern::new(NamePatternKind::Exact, "org.example.Service").unwrap(),
            )
            .unwrap();
        policy.add_activation_start(
            ActivationRule::new(
                NamePattern::new(NamePatternKind::Exact, "org.example.Service").unwrap(),
                None,
            )
            .unwrap(),
        );
        Self::processor_with_policy(policy)
    }

    pub(super) fn processor_with_policy(policy: Policy) -> FilterProcessor {
        FilterProcessor::new(FilterProcessorOptions {
            client_host_process_id: None,
            client_namespace_process_id: None,
            backend: String::from("backend"),
            policy,
            maximum_pending: 8,
            reply_timeout: Duration::from_secs(30),
            maximum_names: 32,
            router: Self::default_router(),
            dynamic_policy: None,
            session_id: 0,
            logger: LogHandle::disabled("test"),
            owners: SharedOwnerTracker::new(32).unwrap(),
            peers: PeerRegistry::new(),
            client_virtual_unique_name: None,
        })
        .unwrap()
    }

    pub(super) fn backend_callback(serial: u32) -> Vec<u8> {
        MessageBuilder::new(MessageKind::MethodCall, serial, ByteOrder::Little)
            .path("/org/example/Service")
            .interface("org.example.Service")
            .member("Callback")
            .sender(":1.42")
            .destination(":1.10")
            .build()
            .unwrap()
    }

    pub(super) fn backend_unicast_signal(serial: u32) -> Vec<u8> {
        MessageBuilder::new(MessageKind::Signal, serial, ByteOrder::Little)
            .path("/org/example/Events")
            .interface("org.example.Events")
            .member("Changed")
            .sender(":1.42")
            .destination(":1.10")
            .build()
            .unwrap()
    }
}
