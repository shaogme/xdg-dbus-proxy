mod management_policy;
mod message;
mod pid_policy;
mod policy;
mod session;
mod validation;

pub use message::{
    BroadcastRule, BusManagementCall, ClientBroadcastSignalRule, ClientDestinationSelector,
    EndpointIdentity, InboundRule, MessageRule, PeerMessageRule,
};
pub use policy::Policy;
pub use session::SessionPolicyState;
pub use validation::{AccessLevel, ManagementDecision};

use crate::{OwnerTracker, PeerRegistry, Router};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PolicyError {
    InvalidInterface,
    InvalidMember,
    InvalidLegacyRule,
    InvalidPeerName,
    DuplicateArgumentIndex,
    InvalidReturnSignature,
    InvalidMessageSignature,
    UnknownBackend(String),
}

#[derive(Clone, Copy)]
pub struct PolicyContext<'a> {
    pub owners: &'a OwnerTracker,
    pub peers: Option<&'a PeerRegistry>,
    pub endpoint: Option<&'a EndpointIdentity>,
    pub client_unique_name: Option<&'a str>,
    pub client_host_process_id: Option<u32>,
    pub client_namespace_process_id: Option<u32>,
    pub router: Option<&'a Router>,
    pub backend: Option<&'a str>,
}

#[cfg(test)]
mod tests {
    use dbus_wire::{ByteOrder, Frame, MatchMessage, MatchRule, MessageBuilder, MessageKind};

    use crate::{
        AccessLevel, ActivationRule, AliasSpec, BroadcastRule, BusManagementCall,
        ClientBroadcastSignalRule, ClientDestinationSelector, EndpointIdentity, InboundRule,
        ManagementDecision, MessageRule, NameOwnerChange, NamePattern, NamePatternKind,
        OwnerTracker, PathPattern, PathPatternKind, PeerMessageRule, PeerRegistry, Policy,
        PolicyContext, PolicyError, PolicyNameSelector, Router, SessionPolicyState,
    };

    const TEST_BUS_NAME: &str = "org.freedesktop.DBus";

    struct InboundFrameSpec {
        serial: u32,
        kind: MessageKind,
        sender: String,
        destination: String,
        path: String,
        interface: String,
        member: String,
    }

    fn context<'a>(owners: &'a OwnerTracker) -> PolicyContext<'a> {
        PolicyContext {
            owners,
            peers: None,
            endpoint: None,
            client_unique_name: None,
            client_host_process_id: None,
            client_namespace_process_id: None,
            router: None,
            backend: None,
        }
    }

    fn context_for_client<'a>(owners: &'a OwnerTracker) -> PolicyContext<'a> {
        PolicyContext {
            client_unique_name: Some(":1.10"),
            ..context(owners)
        }
    }

    fn inbound_frame(spec: InboundFrameSpec) -> Frame {
        Frame::parse(
            MessageBuilder::new(spec.kind, spec.serial, ByteOrder::Little)
                .path(&spec.path)
                .interface(&spec.interface)
                .member(&spec.member)
                .sender(&spec.sender)
                .destination(&spec.destination)
                .build()
                .unwrap(),
            1024,
        )
        .unwrap()
    }

    fn peer_frame(kind: MessageKind, destination: &str, member: &str, signature: &str) -> Frame {
        let body = match signature {
            "s" => MessageBuilder::encode_string("payload", ByteOrder::Little).unwrap(),
            "u" => vec![0; 4],
            "uu" => vec![0; 8],
            _ => Vec::new(),
        };
        Frame::parse(
            MessageBuilder::new(kind, 120, ByteOrder::Little)
                .path("/org/example/Launcher")
                .interface("org.example.Launcher1")
                .member(member)
                .destination(destination)
                .signature(signature)
                .body(body)
                .build()
                .unwrap(),
            1024,
        )
        .unwrap()
    }

    fn peer_owners() -> OwnerTracker {
        let mut owners = OwnerTracker::new(16).unwrap();
        owners.begin_snapshot().unwrap();
        owners
            .apply_snapshot([
                (String::from(":1.10"), String::from(":1.10")),
                (String::from("org.example.Launcher"), String::from(":1.10")),
                (String::from(":1.11"), String::from(":1.11")),
                (String::from("org.example.Client"), String::from(":1.11")),
                (String::from(":1.12"), String::from(":1.12")),
                (String::from("org.example.External"), String::from(":1.12")),
            ])
            .unwrap();
        owners
    }

    fn peer_context<'a>(
        owners: &'a OwnerTracker,
        peers: &'a PeerRegistry,
        endpoint: &'a EndpointIdentity,
        client_unique_name: &'a str,
        backend: &'a str,
    ) -> PolicyContext<'a> {
        PolicyContext {
            owners,
            peers: Some(peers),
            endpoint: Some(endpoint),
            client_unique_name: Some(client_unique_name),
            client_host_process_id: None,
            client_namespace_process_id: None,
            router: None,
            backend: Some(backend),
        }
    }

    fn launcher_peer_rule() -> PeerMessageRule {
        PeerMessageRule::new(
            PolicyNameSelector::Unique,
            ClientDestinationSelector::WellKnown(
                NamePattern::new(NamePatternKind::Exact, "org.example.Launcher").unwrap(),
            ),
            Some(PathPattern::new(PathPatternKind::Exact, "/org/example/Launcher").unwrap()),
            "org.example.Launcher1",
            "Launch",
        )
        .unwrap()
        .with_signature(Some(String::from("s")))
        .unwrap()
    }

    #[test]
    fn rejects_interface_and_member_names_over_255_bytes() {
        let name = NamePattern::new(NamePatternKind::Exact, "org.example.Service").unwrap();
        let maximum_interface = format!("org.{}", "a".repeat(251));
        let maximum_member = "m".repeat(255);
        assert!(
            MessageRule::new(
                name.clone(),
                None,
                Some(maximum_interface),
                Some(maximum_member),
            )
            .is_ok()
        );

        let long_interface = format!("org.{}", "a".repeat(252));
        let long_member = "m".repeat(256);
        assert!(MessageRule::new(name.clone(), None, Some(long_interface.clone()), None).is_err());
        assert!(MessageRule::new(name.clone(), None, None, Some(long_member.clone())).is_err());
        assert!(
            MessageRule::parse_legacy(name.clone(), &format!("{long_interface}.Method")).is_err()
        );
        assert!(MessageRule::parse_legacy(name, &format!("org.example.{long_member}")).is_err());
    }

    #[test]
    fn bus_peer_calls_and_broadcast_signals_need_explicit_talk_access() {
        let owners = OwnerTracker::new(8).unwrap();
        let call = Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 1, ByteOrder::Little)
                .path("/org/freedesktop/DBus")
                .interface("org.freedesktop.DBus.Peer")
                .member("Ping")
                .destination(TEST_BUS_NAME)
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        let signal = Frame::parse(
            MessageBuilder::new(MessageKind::Signal, 2, ByteOrder::Little)
                .path("/org/example/Signal")
                .interface("org.example.Signal")
                .member("Changed")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        let mut policy = Policy::new();
        assert!(!policy.allows_client_call(TEST_BUS_NAME, call.header(), context(&owners)));
        assert!(!policy.allows_client_signal(signal.header(), context(&owners)));
        policy
            .add_access(
                AccessLevel::Talk,
                NamePattern::new(NamePatternKind::Exact, TEST_BUS_NAME).unwrap(),
            )
            .unwrap();
        assert!(policy.allows_client_call(TEST_BUS_NAME, call.header(), context(&owners)));
        assert!(policy.allows_client_signal(signal.header(), context(&owners)));
    }

    #[test]
    fn client_broadcast_signal_rules_are_directional_and_match_header_fields() {
        let owners = OwnerTracker::new(8).unwrap();
        let mut policy = Policy::new();
        policy.add_client_broadcast_signal_rule(
            ClientBroadcastSignalRule::new(
                Some(PathPattern::new(PathPatternKind::Exact, "/com/canonical/dbusmenu").unwrap()),
                "com.canonical.dbusmenu",
                "LayoutUpdated",
            )
            .unwrap(),
        );
        let matching = Frame::parse(
            MessageBuilder::new(MessageKind::Signal, 3, ByteOrder::Little)
                .path("/com/canonical/dbusmenu")
                .interface("com.canonical.dbusmenu")
                .member("LayoutUpdated")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        let wrong_interface = Frame::parse(
            MessageBuilder::new(MessageKind::Signal, 4, ByteOrder::Little)
                .path("/com/canonical/dbusmenu")
                .interface("com.example.dbusmenu")
                .member("LayoutUpdated")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        let wrong_member = Frame::parse(
            MessageBuilder::new(MessageKind::Signal, 5, ByteOrder::Little)
                .path("/com/canonical/dbusmenu")
                .interface("com.canonical.dbusmenu")
                .member("Other")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        let wrong_path = Frame::parse(
            MessageBuilder::new(MessageKind::Signal, 6, ByteOrder::Little)
                .path("/com/canonical/other")
                .interface("com.canonical.dbusmenu")
                .member("LayoutUpdated")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        let unicast = Frame::parse(
            MessageBuilder::new(MessageKind::Signal, 7, ByteOrder::Little)
                .path("/com/canonical/dbusmenu")
                .interface("com.canonical.dbusmenu")
                .member("LayoutUpdated")
                .destination("org.example.Service")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();

        assert!(policy.allows_client_signal(matching.header(), context(&owners)));
        assert!(!policy.allows_client_signal(wrong_interface.header(), context(&owners)));
        assert!(!policy.allows_client_signal(wrong_member.header(), context(&owners)));
        assert!(!policy.allows_client_signal(wrong_path.header(), context(&owners)));
        assert!(!policy.allows_client_signal(unicast.header(), context(&owners)));

        let mut backend_broadcast_only = Policy::new();
        backend_broadcast_only.add_backend_broadcast_signal_rule(BroadcastRule::new(
            MessageRule::new(
                NamePattern::new(NamePatternKind::Exact, "org.example.Service").unwrap(),
                Some(PathPattern::new(PathPatternKind::Exact, "/com/canonical/dbusmenu").unwrap()),
                Some(String::from("com.canonical.dbusmenu")),
                Some(String::from("LayoutUpdated")),
            )
            .unwrap(),
        ));
        assert!(!backend_broadcast_only.allows_client_signal(matching.header(), context(&owners)));

        let mut broad_talk = Policy::new();
        broad_talk
            .add_access(
                AccessLevel::Talk,
                NamePattern::new(NamePatternKind::Exact, TEST_BUS_NAME).unwrap(),
            )
            .unwrap();
        assert!(broad_talk.allows_client_signal(matching.header(), context(&owners)));
    }

    #[test]
    fn access_for_one_owned_name_does_not_spread_to_its_siblings() {
        let mut owners = OwnerTracker::new(8).unwrap();
        owners.begin_snapshot().unwrap();
        owners
            .apply_snapshot([
                (String::from("org.example.A"), String::from(":1.42")),
                (String::from("org.example.B"), String::from(":1.42")),
                (String::from(":1.42"), String::from(":1.42")),
            ])
            .unwrap();
        let mut policy = Policy::new();
        policy
            .add_access(
                AccessLevel::Talk,
                NamePattern::new(NamePatternKind::Exact, "org.example.A").unwrap(),
            )
            .unwrap();

        assert_eq!(
            policy.level_for("org.example.A", context(&owners)),
            Some(AccessLevel::Talk)
        );
        assert_eq!(policy.level_for("org.example.B", context(&owners)), None);
        assert_eq!(
            policy.level_for(":1.42", context(&owners)),
            Some(AccessLevel::Talk)
        );
    }

    #[test]
    fn call_and_broadcast_rules_make_names_visible_without_widening_message_access() {
        let owners = OwnerTracker::new(8).unwrap();
        let call_name = NamePattern::new(NamePatternKind::Exact, "org.example.Call").unwrap();
        let broadcast_name =
            NamePattern::new(NamePatternKind::Exact, "org.example.Broadcast").unwrap();
        let mut policy = Policy::new();
        policy.add_client_call_rule(
            MessageRule::new(
                call_name,
                None,
                Some(String::from("org.example.Call")),
                Some(String::from("Allowed")),
            )
            .unwrap(),
        );
        policy.add_backend_broadcast_signal_rule(BroadcastRule::new(
            MessageRule::new(
                broadcast_name,
                None,
                Some(String::from("org.example.Events")),
                Some(String::from("Changed")),
            )
            .unwrap(),
        ));

        assert_eq!(
            policy.level_for("org.example.Call", context(&owners)),
            Some(AccessLevel::Talk)
        );
        assert_eq!(
            policy.level_for("org.example.Broadcast", context(&owners)),
            Some(AccessLevel::Talk)
        );
        assert_eq!(
            policy.filter_names(
                [
                    "org.example.Call",
                    "org.example.Broadcast",
                    "org.example.Hidden"
                ],
                context(&owners),
            ),
            vec![
                String::from("org.example.Call"),
                String::from("org.example.Broadcast")
            ]
        );

        let unrelated_call = Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 1, ByteOrder::Little)
                .path("/org/example/Call")
                .interface("org.example.Call")
                .member("Denied")
                .destination("org.example.Call")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        assert!(!policy.allows_client_call(
            "org.example.Call",
            unrelated_call.header(),
            context(&owners)
        ));
        let matching_call = Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 3, ByteOrder::Little)
                .path("/org/example/Call")
                .interface("org.example.Call")
                .member("Allowed")
                .destination("org.example.Call")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        assert!(policy.allows_client_call(
            "org.example.Call",
            matching_call.header(),
            context(&owners)
        ));

        let unrelated_signal = Frame::parse(
            MessageBuilder::new(MessageKind::Signal, 2, ByteOrder::Little)
                .path("/org/example/Events")
                .interface("org.example.OtherEvents")
                .member("Changed")
                .sender("org.example.Broadcast")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        let mut session = SessionPolicyState::default();
        assert!(session.register_subscription(MatchRule::parse("").unwrap()));
        assert!(!policy.allows_backend_broadcast_signal(
            MatchMessage {
                header: unrelated_signal.header(),
                arguments: &[],
            },
            &session,
            context(&owners),
        ));
        let matching_signal = Frame::parse(
            MessageBuilder::new(MessageKind::Signal, 4, ByteOrder::Little)
                .path("/org/example/Events")
                .interface("org.example.Events")
                .member("Changed")
                .sender("org.example.Broadcast")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        assert!(policy.allows_backend_broadcast_signal(
            MatchMessage {
                header: matching_signal.header(),
                arguments: &[],
            },
            &session,
            context(&owners),
        ));
    }

    #[test]
    fn backend_inbound_talk_and_destination_ownership_are_independent() {
        let mut owners = OwnerTracker::new(8).unwrap();
        owners.begin_snapshot().unwrap();
        owners
            .apply_snapshot([
                (
                    String::from("org.example.ClientService"),
                    String::from(":1.10"),
                ),
                (
                    String::from("org.example.OtherService"),
                    String::from(":1.11"),
                ),
            ])
            .unwrap();
        let context = PolicyContext {
            client_host_process_id: Some(10),
            client_namespace_process_id: Some(10),
            ..context_for_client(&owners)
        };
        let callback = inbound_frame(InboundFrameSpec {
            serial: 40,
            kind: MessageKind::MethodCall,
            sender: String::from(":1.42"),
            destination: String::from(":1.10"),
            path: String::from("/org/example/Service"),
            interface: String::from("org.example.Service"),
            member: String::from("Callback"),
        });
        let signal = inbound_frame(InboundFrameSpec {
            serial: 41,
            kind: MessageKind::Signal,
            sender: String::from(":1.42"),
            destination: String::from(":1.10"),
            path: String::from("/org/example/Events"),
            interface: String::from("org.example.Events"),
            member: String::from("Changed"),
        });
        let mut talk_policy = Policy::new();
        talk_policy
            .add_access(AccessLevel::Talk, PolicyNameSelector::Unique)
            .unwrap();
        assert!(talk_policy.allows_backend_inbound(callback.header(), context));
        assert!(talk_policy.allows_backend_inbound(signal.header(), context));

        let other_target = inbound_frame(InboundFrameSpec {
            serial: 42,
            kind: MessageKind::MethodCall,
            sender: String::from(":1.42"),
            destination: String::from("org.example.OtherService"),
            path: String::from("/org/example/Service"),
            interface: String::from("org.example.Service"),
            member: String::from("Callback"),
        });
        assert!(!talk_policy.allows_backend_inbound(other_target.header(), context));
        let unknown_target = inbound_frame(InboundFrameSpec {
            serial: 43,
            kind: MessageKind::Signal,
            sender: String::from(":1.42"),
            destination: String::from("org.example.UnknownService"),
            path: String::from("/org/example/Events"),
            interface: String::from("org.example.Events"),
            member: String::from("Changed"),
        });
        assert!(!talk_policy.allows_backend_inbound(unknown_target.header(), context));

        let mut see_policy = Policy::new();
        see_policy
            .add_access(AccessLevel::See, PolicyNameSelector::Unique)
            .unwrap();
        assert!(!see_policy.allows_backend_inbound(callback.header(), context));
        let mut own_policy = Policy::new();
        own_policy
            .add_own(NamePattern::new(NamePatternKind::Exact, "org.example.ClientService").unwrap())
            .unwrap();
        own_policy
            .add_own(NamePattern::new(NamePatternKind::Exact, "org.example.Service").unwrap())
            .unwrap();
        assert!(!own_policy.allows_backend_inbound(callback.header(), context));
        assert!(!own_policy.allows_backend_inbound(signal.header(), context));
        assert!(!talk_policy.allows_backend_inbound(
            callback.header(),
            PolicyContext {
                client_unique_name: None,
                ..context
            },
        ));
    }

    #[test]
    fn callback_and_unicast_signal_rules_match_separate_complete_headers() {
        let source_sender = "org.internal.Service-77-1";
        let source_client = "org.internal.Client-42-1";
        let source_host_pid_client = "org.internal.Client-4100-1";
        let source_other_client = "org.internal.Client-42-2";
        let visible_sender = "org.public.Service-77-7";
        let visible_client = "org.public.Client-42-5";
        let visible_host_pid_client = "org.public.Client-4100-5";
        let visible_other_client = "org.public.Client-42-7";
        let router = Router::new(
            [String::from("host"), String::from("container")],
            Some(String::from("host")),
            Vec::new(),
            Vec::new(),
            vec![
                AliasSpec::new("host", source_sender, visible_sender),
                AliasSpec::new("host", source_client, visible_client),
                AliasSpec::new("host", source_host_pid_client, visible_host_pid_client),
                AliasSpec::new("host", source_other_client, visible_other_client),
            ],
        )
        .unwrap();
        let mut owners = OwnerTracker::new(8).unwrap();
        owners.begin_snapshot().unwrap();
        owners
            .apply_snapshot([
                (String::from(source_client), String::from(":1.10")),
                (String::from(source_host_pid_client), String::from(":1.10")),
                (String::from(source_other_client), String::from(":1.11")),
                (String::from(source_sender), String::from(":1.42")),
            ])
            .unwrap();
        owners.record_process_id(":1.10", 4100);
        owners.record_process_id(":1.42", 77);
        let context = PolicyContext {
            owners: &owners,
            peers: None,
            endpoint: None,
            client_unique_name: Some(":1.10"),
            client_host_process_id: Some(4100),
            client_namespace_process_id: Some(42),
            router: Some(&router),
            backend: Some("host"),
        };
        let sender = NamePattern::new(NamePatternKind::PidId, "org.public.Service").unwrap();
        let destination = ClientDestinationSelector::WellKnown(
            NamePattern::new(NamePatternKind::PidId, "org.public.Client").unwrap(),
        );
        let callback_rule = InboundRule::new(
            sender.clone(),
            destination.clone(),
            Some(PathPattern::new(PathPatternKind::Exact, "/org/example/Client").unwrap()),
            "org.example.Client1",
            "Notify",
        )
        .unwrap();
        let signal_rule = InboundRule::new(
            sender,
            ClientDestinationSelector::Unique,
            None,
            "org.example.Events1",
            "Changed",
        )
        .unwrap();
        let callback = inbound_frame(InboundFrameSpec {
            serial: 50,
            kind: MessageKind::MethodCall,
            sender: String::from(":1.42"),
            destination: String::from(source_client),
            path: String::from("/org/example/Client"),
            interface: String::from("org.example.Client1"),
            member: String::from("Notify"),
        });
        let host_pid_callback = inbound_frame(InboundFrameSpec {
            serial: 57,
            kind: MessageKind::MethodCall,
            sender: String::from(":1.42"),
            destination: String::from(source_host_pid_client),
            path: String::from("/org/example/Client"),
            interface: String::from("org.example.Client1"),
            member: String::from("Notify"),
        });
        let other_owner_callback = inbound_frame(InboundFrameSpec {
            serial: 58,
            kind: MessageKind::MethodCall,
            sender: String::from(":1.42"),
            destination: String::from(source_other_client),
            path: String::from("/org/example/Client"),
            interface: String::from("org.example.Client1"),
            member: String::from("Notify"),
        });
        let signal = inbound_frame(InboundFrameSpec {
            serial: 51,
            kind: MessageKind::Signal,
            sender: String::from(":1.42"),
            destination: String::from(":1.10"),
            path: String::from("/org/example/Events"),
            interface: String::from("org.example.Events1"),
            member: String::from("Changed"),
        });
        let mut policy = Policy::new();
        policy.add_backend_method_call_rule(callback_rule);
        assert!(policy.allows_backend_inbound(callback.header(), context));
        assert!(!policy.allows_backend_inbound(host_pid_callback.header(), context));
        assert!(!policy.allows_backend_inbound(other_owner_callback.header(), context));
        assert!(!policy.allows_backend_inbound(signal.header(), context));

        policy.add_backend_unicast_signal_rule(signal_rule);
        assert!(policy.allows_backend_inbound(signal.header(), context));
        let mismatches = [
            inbound_frame(InboundFrameSpec {
                serial: 52,
                kind: MessageKind::MethodCall,
                sender: String::from(":1.11"),
                destination: String::from(source_client),
                path: String::from("/org/example/Client"),
                interface: String::from("org.example.Client1"),
                member: String::from("Notify"),
            }),
            inbound_frame(InboundFrameSpec {
                serial: 53,
                kind: MessageKind::MethodCall,
                sender: String::from(":1.42"),
                destination: String::from("org.example.OtherService"),
                path: String::from("/org/example/Client"),
                interface: String::from("org.example.Client1"),
                member: String::from("Notify"),
            }),
            inbound_frame(InboundFrameSpec {
                serial: 54,
                kind: MessageKind::MethodCall,
                sender: String::from(":1.42"),
                destination: String::from(source_client),
                path: String::from("/org/example/Other"),
                interface: String::from("org.example.Client1"),
                member: String::from("Notify"),
            }),
            inbound_frame(InboundFrameSpec {
                serial: 55,
                kind: MessageKind::MethodCall,
                sender: String::from(":1.42"),
                destination: String::from(source_client),
                path: String::from("/org/example/Client"),
                interface: String::from("org.example.Other1"),
                member: String::from("Notify"),
            }),
            inbound_frame(InboundFrameSpec {
                serial: 56,
                kind: MessageKind::MethodCall,
                sender: String::from(":1.42"),
                destination: String::from(source_client),
                path: String::from("/org/example/Client"),
                interface: String::from("org.example.Client1"),
                member: String::from("Other"),
            }),
        ];
        assert!(
            mismatches
                .iter()
                .all(|frame| !policy.allows_backend_inbound(frame.header(), context))
        );

        let wrong_backend = PolicyContext {
            backend: Some("container"),
            ..context
        };
        assert!(!policy.allows_backend_inbound(callback.header(), wrong_backend));
    }

    #[test]
    fn pid_id_inbound_destinations_use_namespace_pid_and_keep_other_selectors() {
        let target_namespace_name = "org.example.Target-42-1";
        let target_host_name = "org.example.Target-4100-1";
        let target_namespace_child = "org.example.Target.Child";
        let sender_name = "org.example.Sender-4100-1";
        let mut owners = OwnerTracker::new(8).unwrap();
        owners.begin_snapshot().unwrap();
        owners
            .apply_snapshot([
                (String::from(target_namespace_name), String::from(":1.10")),
                (String::from(target_host_name), String::from(":1.10")),
                (String::from(target_namespace_child), String::from(":1.10")),
                (String::from(sender_name), String::from(":1.10")),
            ])
            .unwrap();
        owners.record_process_id(":1.10", 4100);
        let context = PolicyContext {
            owners: &owners,
            peers: None,
            endpoint: None,
            client_unique_name: Some(":1.10"),
            client_host_process_id: Some(4100),
            client_namespace_process_id: Some(42),
            router: None,
            backend: None,
        };
        let callback = inbound_frame(InboundFrameSpec {
            serial: 80,
            kind: MessageKind::MethodCall,
            sender: String::from(":1.10"),
            destination: String::from(target_namespace_name),
            path: String::from("/org/example/Client"),
            interface: String::from("org.example.Callback"),
            member: String::from("Quit"),
        });
        let host_pid_callback = inbound_frame(InboundFrameSpec {
            serial: 81,
            kind: MessageKind::MethodCall,
            sender: String::from(":1.10"),
            destination: String::from(target_host_name),
            path: String::from("/org/example/Client"),
            interface: String::from("org.example.Callback"),
            member: String::from("Quit"),
        });
        let namespace_callback = inbound_frame(InboundFrameSpec {
            serial: 85,
            kind: MessageKind::MethodCall,
            sender: String::from(":1.10"),
            destination: String::from(target_namespace_child),
            path: String::from("/org/example/Client"),
            interface: String::from("org.example.Callback"),
            member: String::from("Quit"),
        });
        let signal = inbound_frame(InboundFrameSpec {
            serial: 82,
            kind: MessageKind::Signal,
            sender: String::from(":1.10"),
            destination: String::from(target_namespace_name),
            path: String::from("/org/example/Events"),
            interface: String::from("org.example.Events"),
            member: String::from("Changed"),
        });
        let host_pid_signal = inbound_frame(InboundFrameSpec {
            serial: 83,
            kind: MessageKind::Signal,
            sender: String::from(":1.10"),
            destination: String::from(target_host_name),
            path: String::from("/org/example/Events"),
            interface: String::from("org.example.Events"),
            member: String::from("Changed"),
        });
        let sender_selector =
            NamePattern::new(NamePatternKind::PidId, "org.example.Sender").unwrap();
        let destination_selector = ClientDestinationSelector::WellKnown(
            NamePattern::new(NamePatternKind::PidId, "org.example.Target").unwrap(),
        );
        let callback_rule = InboundRule::new(
            sender_selector.clone(),
            destination_selector.clone(),
            None,
            "org.example.Callback",
            "Quit",
        )
        .unwrap();
        let signal_rule = InboundRule::new(
            sender_selector,
            destination_selector,
            None,
            "org.example.Events",
            "Changed",
        )
        .unwrap();
        let mut callback_policy = Policy::new();
        callback_policy.add_backend_method_call_rule(callback_rule);
        let mut signal_policy = Policy::new();
        signal_policy.add_backend_unicast_signal_rule(signal_rule);

        assert!(callback_policy.allows_backend_inbound(callback.header(), context));
        assert!(!callback_policy.allows_backend_inbound(host_pid_callback.header(), context));
        assert!(signal_policy.allows_backend_inbound(signal.header(), context));
        assert!(!signal_policy.allows_backend_inbound(host_pid_signal.header(), context));

        for namespace_process_id in [None, Some(0)] {
            let unavailable_context = PolicyContext {
                client_namespace_process_id: namespace_process_id,
                ..context
            };
            assert!(
                !callback_policy.allows_backend_inbound(callback.header(), unavailable_context)
            );
            assert!(!signal_policy.allows_backend_inbound(signal.header(), unavailable_context));
        }

        let unavailable_context = PolicyContext {
            client_namespace_process_id: None,
            ..context
        };
        let exact_rule = InboundRule::new(
            PolicyNameSelector::Unique,
            ClientDestinationSelector::WellKnown(
                NamePattern::new(NamePatternKind::Exact, target_host_name).unwrap(),
            ),
            None,
            "org.example.Callback",
            "Quit",
        )
        .unwrap();
        let namespace_rule = InboundRule::new(
            PolicyNameSelector::Unique,
            ClientDestinationSelector::WellKnown(
                NamePattern::new(NamePatternKind::Namespace, "org.example.Target").unwrap(),
            ),
            None,
            "org.example.Callback",
            "Quit",
        )
        .unwrap();
        let unique_frame = inbound_frame(InboundFrameSpec {
            serial: 84,
            kind: MessageKind::MethodCall,
            sender: String::from(":1.10"),
            destination: String::from(":1.10"),
            path: String::from("/org/example/Client"),
            interface: String::from("org.example.Callback"),
            member: String::from("Quit"),
        });
        let unique_rule = InboundRule::new(
            PolicyNameSelector::Unique,
            ClientDestinationSelector::Unique,
            None,
            "org.example.Callback",
            "Quit",
        )
        .unwrap();
        let mut exact_policy = Policy::new();
        exact_policy.add_backend_method_call_rule(exact_rule);
        assert!(
            exact_policy.allows_backend_inbound(host_pid_callback.header(), unavailable_context)
        );
        let mut namespace_policy = Policy::new();
        namespace_policy.add_backend_method_call_rule(namespace_rule);
        assert!(
            namespace_policy
                .allows_backend_inbound(namespace_callback.header(), unavailable_context)
        );
        let mut unique_policy = Policy::new();
        unique_policy.add_backend_method_call_rule(unique_rule);
        assert!(unique_policy.allows_backend_inbound(unique_frame.header(), unavailable_context));
    }

    #[test]
    fn backend_inbound_owner_snapshots_and_pid_identity_fail_closed() {
        let sender_name = "org.example.Service-42-1";
        let client_name = "org.example.Client-10-1";
        let mut owners = OwnerTracker::new(8).unwrap();
        owners.begin_snapshot().unwrap();
        owners
            .apply_snapshot([
                (String::from(sender_name), String::from(":1.42")),
                (String::from(client_name), String::from(":1.10")),
            ])
            .unwrap();
        owners.record_process_id(":1.42", 42);
        owners.record_process_id(":1.10", 10);
        let context = PolicyContext {
            client_host_process_id: Some(10),
            client_namespace_process_id: Some(10),
            ..context_for_client(&owners)
        };
        let rule = InboundRule::new(
            NamePattern::new(NamePatternKind::PidId, "org.example.Service").unwrap(),
            ClientDestinationSelector::WellKnown(
                NamePattern::new(NamePatternKind::PidId, "org.example.Client").unwrap(),
            ),
            None,
            "org.example.Client1",
            "Notify",
        )
        .unwrap();
        let callback = inbound_frame(InboundFrameSpec {
            serial: 60,
            kind: MessageKind::MethodCall,
            sender: String::from(":1.42"),
            destination: String::from(client_name),
            path: String::from("/org/example/Client"),
            interface: String::from("org.example.Client1"),
            member: String::from("Notify"),
        });
        let mut policy = Policy::new();
        policy.add_backend_method_call_rule(rule.clone());
        assert!(policy.allows_backend_inbound(callback.header(), context));

        owners.begin_snapshot().unwrap();
        let pending_context = context_for_client(&owners);
        assert!(!policy.allows_backend_inbound(callback.header(), pending_context));
        let direct = inbound_frame(InboundFrameSpec {
            serial: 61,
            kind: MessageKind::MethodCall,
            sender: String::from(":1.42"),
            destination: String::from(":1.10"),
            path: String::from("/org/example/Client"),
            interface: String::from("org.example.Client1"),
            member: String::from("Notify"),
        });
        let direct_rule = InboundRule::new(
            PolicyNameSelector::Unique,
            ClientDestinationSelector::Unique,
            None,
            "org.example.Client1",
            "Notify",
        )
        .unwrap();
        let mut direct_policy = Policy::new();
        direct_policy.add_backend_method_call_rule(direct_rule);
        assert!(direct_policy.allows_backend_inbound(direct.header(), pending_context));

        owners
            .apply_snapshot([
                (String::from(sender_name), String::from(":1.43")),
                (String::from(client_name), String::from(":1.11")),
            ])
            .unwrap();
        let transferred_context = context_for_client(&owners);
        assert!(!policy.allows_backend_inbound(callback.header(), transferred_context));

        let mut unknown_pid_owners = OwnerTracker::new(8).unwrap();
        unknown_pid_owners.begin_snapshot().unwrap();
        unknown_pid_owners
            .apply_snapshot([
                (String::from(sender_name), String::from(":1.42")),
                (String::from(client_name), String::from(":1.10")),
            ])
            .unwrap();
        assert!(!policy.allows_backend_inbound(
            callback.header(),
            context_for_client(&unknown_pid_owners),
        ));
    }

    #[test]
    fn unique_broadcast_rules_keep_field_and_subscription_checks() {
        let owners = OwnerTracker::new(8).unwrap();
        let context = context(&owners);
        let mut policy = Policy::new();
        policy.add_backend_broadcast_signal_rule(BroadcastRule::new(
            MessageRule::new(
                PolicyNameSelector::Unique,
                Some(PathPattern::new(PathPatternKind::Exact, "/org/example/Events").unwrap()),
                Some(String::from("org.example.Events")),
                Some(String::from("Changed")),
            )
            .unwrap(),
        ));
        let matching = Frame::parse(
            MessageBuilder::new(MessageKind::Signal, 7, ByteOrder::Little)
                .path("/org/example/Events")
                .interface("org.example.Events")
                .member("Changed")
                .sender(":1.42")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        let wrong_member = Frame::parse(
            MessageBuilder::new(MessageKind::Signal, 8, ByteOrder::Little)
                .path("/org/example/Events")
                .interface("org.example.Events")
                .member("Other")
                .sender(":1.42")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        let message = |header| MatchMessage {
            header,
            arguments: &[],
        };
        let mut session = SessionPolicyState::default();

        assert!(!policy.allows_backend_broadcast_signal(
            message(matching.header()),
            &session,
            context
        ));
        assert!(
            session.register_subscription(
                MatchRule::parse("type='signal',interface='org.example.Events',member='Changed'")
                    .unwrap()
            )
        );
        assert!(policy.allows_backend_broadcast_signal(
            message(matching.header()),
            &session,
            context
        ));
        assert!(!policy.allows_backend_broadcast_signal(
            message(wrong_member.header()),
            &session,
            context
        ));
    }

    #[test]
    fn broadcast_signals_skip_owned_name_matches_for_incomplete_snapshots() {
        let service = "org.example.Service";
        let mut owners = OwnerTracker::new(8).unwrap();
        owners.begin_snapshot().unwrap();
        owners
            .apply_snapshot([
                (String::from(service), String::from(":1.42")),
                (String::from(":1.42"), String::from(":1.42")),
            ])
            .unwrap();

        let mut pending_owners = owners.clone();
        pending_owners.begin_snapshot().unwrap();
        let mut failed_owners = owners.clone();
        failed_owners.begin_snapshot().unwrap();
        assert!(
            failed_owners
                .apply_snapshot([(String::from("invalid name"), String::from(":1.43"))])
                .is_err()
        );
        assert!(!pending_owners.snapshot_complete());
        assert!(!failed_owners.snapshot_complete());
        assert_eq!(failed_owners.owner_of(service), Some(":1.42"));

        let signal = Frame::parse(
            MessageBuilder::new(MessageKind::Signal, 9, ByteOrder::Little)
                .path("/org/example/Events")
                .interface("org.example.Events")
                .member("Changed")
                .sender(":1.42")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        let message = MatchMessage {
            header: signal.header(),
            arguments: &[],
        };
        let mut any_signal_subscription = SessionPolicyState::default();
        assert!(any_signal_subscription.register_subscription(MatchRule::parse("").unwrap()));
        let incomplete_owners = [&pending_owners, &failed_owners];

        let mut owned_name_broadcast = Policy::new();
        owned_name_broadcast.add_backend_broadcast_signal_rule(BroadcastRule::new(
            MessageRule::new(
                NamePattern::new(NamePatternKind::Exact, service).unwrap(),
                None,
                None,
                None,
            )
            .unwrap(),
        ));
        assert!(owned_name_broadcast.allows_backend_broadcast_signal(
            message,
            &any_signal_subscription,
            context(&owners),
        ));
        for incomplete in incomplete_owners {
            assert!(!owned_name_broadcast.allows_backend_broadcast_signal(
                message,
                &any_signal_subscription,
                context(incomplete),
            ));
        }

        let mut owned_name_talk = Policy::new();
        owned_name_talk
            .add_access(
                AccessLevel::Talk,
                NamePattern::new(NamePatternKind::Exact, service).unwrap(),
            )
            .unwrap();
        assert!(owned_name_talk.allows_backend_broadcast_signal(
            message,
            &any_signal_subscription,
            context(&owners),
        ));
        for incomplete in incomplete_owners {
            assert!(!owned_name_talk.allows_backend_broadcast_signal(
                message,
                &any_signal_subscription,
                context(incomplete),
            ));
        }

        let mut owned_name_subscription = SessionPolicyState::default();
        assert!(owned_name_subscription.register_subscription(
            MatchRule::parse("type='signal',sender='org.example.Service'").unwrap()
        ));
        assert!(owned_name_broadcast.allows_backend_broadcast_signal(
            message,
            &owned_name_subscription,
            context(&owners),
        ));
        for incomplete in incomplete_owners {
            assert!(!owned_name_broadcast.allows_backend_broadcast_signal(
                message,
                &owned_name_subscription,
                context(incomplete),
            ));
        }

        let mut unique_sender_access = Policy::new();
        unique_sender_access
            .add_access(AccessLevel::Talk, PolicyNameSelector::Unique)
            .unwrap();
        let mut unique_sender_broadcast = Policy::new();
        unique_sender_broadcast.add_backend_broadcast_signal_rule(BroadcastRule::new(
            MessageRule::new(PolicyNameSelector::Unique, None, None, None).unwrap(),
        ));
        for incomplete in incomplete_owners {
            assert!(unique_sender_access.allows_backend_broadcast_signal(
                message,
                &any_signal_subscription,
                context(incomplete),
            ));
            assert!(unique_sender_broadcast.allows_backend_broadcast_signal(
                message,
                &any_signal_subscription,
                context(incomplete),
            ));
        }
    }

    #[test]
    fn own_only_authorizes_name_ownership_operations() {
        let name = "org.example.Service";
        let mut policy = Policy::new();
        policy
            .add_own(NamePattern::new(NamePatternKind::Exact, name).unwrap())
            .unwrap();
        let owners = OwnerTracker::new(8).unwrap();
        let context = context(&owners);
        assert_eq!(policy.level_for(name, context), None);
        let management_header = |serial, member, signature| {
            let mut body = MessageBuilder::encode_string(name, ByteOrder::Little).unwrap();
            if signature == "su" {
                while body.len() % 4 != 0 {
                    body.push(0);
                }
                body.extend_from_slice(&0_u32.to_le_bytes());
            }
            Frame::parse(
                MessageBuilder::new(MessageKind::MethodCall, serial, ByteOrder::Little)
                    .path("/org/freedesktop/DBus")
                    .interface(TEST_BUS_NAME)
                    .member(member)
                    .destination(TEST_BUS_NAME)
                    .signature(signature)
                    .body(body)
                    .build()
                    .unwrap(),
                1024,
            )
            .unwrap()
        };
        let request_header = management_header(70, "RequestName", "su");
        let request = BusManagementCall::new("RequestName", "su", Some(name.to_owned()));
        let mut session = SessionPolicyState::default();
        assert_eq!(
            policy.authorize_management_call(
                request_header.header(),
                &request,
                &mut session,
                context,
            ),
            ManagementDecision::Forward {
                output_signature: "u"
            }
        );
        let release_header = management_header(71, "ReleaseName", "s");
        let release = BusManagementCall::new("ReleaseName", "s", Some(name.to_owned()));
        assert_eq!(
            policy.authorize_management_call(
                release_header.header(),
                &release,
                &mut session,
                context,
            ),
            ManagementDecision::Forward {
                output_signature: "u"
            }
        );
        let queued_header = management_header(72, "ListQueuedOwners", "s");
        let queued = BusManagementCall::new("ListQueuedOwners", "s", Some(name.to_owned()));
        assert_eq!(
            policy.authorize_management_call(
                queued_header.header(),
                &queued,
                &mut session,
                context,
            ),
            ManagementDecision::Deny
        );
        policy
            .add_access(
                AccessLevel::See,
                NamePattern::new(NamePatternKind::Exact, name).unwrap(),
            )
            .unwrap();
        assert_eq!(
            policy.authorize_management_call(
                queued_header.header(),
                &queued,
                &mut session,
                context,
            ),
            ManagementDecision::Forward {
                output_signature: "as"
            }
        );
    }

    #[test]
    fn service_activation_patterns_are_independent_from_other_access() {
        let name = "org.freedesktop.portal.Desktop";
        let owners = OwnerTracker::new(8).unwrap();
        let router = Router::new(
            [String::from("session")],
            Some(String::from("session")),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let context = PolicyContext {
            router: Some(&router),
            backend: Some("session"),
            ..context(&owners)
        };
        let mut talk_policy = Policy::new();
        talk_policy
            .add_access(
                AccessLevel::Talk,
                NamePattern::new(NamePatternKind::Exact, name).unwrap(),
            )
            .unwrap();
        let request = |serial, member, signature, requested_name| {
            let mut body =
                MessageBuilder::encode_string(requested_name, ByteOrder::Little).unwrap();
            if signature == "su" {
                while body.len() % 4 != 0 {
                    body.push(0);
                }
                body.extend_from_slice(&0_u32.to_le_bytes());
            }
            Frame::parse(
                MessageBuilder::new(MessageKind::MethodCall, serial, ByteOrder::Little)
                    .path("/org/freedesktop/DBus")
                    .interface(TEST_BUS_NAME)
                    .member(member)
                    .destination(TEST_BUS_NAME)
                    .signature(signature)
                    .body(body)
                    .build()
                    .unwrap(),
                1024,
            )
            .unwrap()
        };
        let mut session = SessionPolicyState::default();
        let denied = request(91, "StartServiceByName", "su", name);
        assert_eq!(
            talk_policy.authorize_management_call(
                denied.header(),
                &BusManagementCall::new("StartServiceByName", "su", Some(name.to_owned())),
                &mut session,
                context,
            ),
            ManagementDecision::Deny
        );

        let mut policy = Policy::new();
        let exact = NamePattern::new(NamePatternKind::Exact, name).unwrap();
        policy.add_activation_start(ActivationRule::new(exact.clone(), None).unwrap());
        policy.add_activation_start(ActivationRule::new(exact, None).unwrap());
        let allowed = request(92, "StartServiceByName", "su", name);
        assert_eq!(
            policy.authorize_management_call(
                allowed.header(),
                &BusManagementCall::new("StartServiceByName", "su", Some(name.to_owned())),
                &mut session,
                context,
            ),
            ManagementDecision::Forward {
                output_signature: "u"
            }
        );
        for (serial, other_name) in [
            (93, "org.freedesktop.portal.Desktop2"),
            (94, "org.freedesktop.portal.Desktop.Helper"),
            (95, ":1.42"),
        ] {
            let other = request(serial, "StartServiceByName", "su", other_name);
            assert_eq!(
                policy.authorize_management_call(
                    other.header(),
                    &BusManagementCall::new(
                        "StartServiceByName",
                        "su",
                        Some(other_name.to_owned()),
                    ),
                    &mut session,
                    context,
                ),
                ManagementDecision::Deny
            );
        }
        let namespace =
            NamePattern::new(NamePatternKind::Namespace, "org.example.Firefox").unwrap();
        policy.add_activation_start(ActivationRule::new(namespace, None).unwrap());
        assert!(policy.allows_activation_start("org.example.Firefox", "session"));
        assert!(policy.allows_activation_start("org.example.Firefox.profile_1", "session"));
        assert!(!policy.allows_activation_start("org.example.Firefox2", "session"));
        assert!(!policy.allows_activation_start("org.example.Other", "session"));
        assert!(!policy.allows_activation_start(":1.42", "session"));
        let namespace_request = request(
            100,
            "StartServiceByName",
            "su",
            "org.example.Firefox.profile_1",
        );
        assert_eq!(
            policy.authorize_management_call(
                namespace_request.header(),
                &BusManagementCall::new(
                    "StartServiceByName",
                    "su",
                    Some(String::from("org.example.Firefox.profile_1")),
                ),
                &mut session,
                context,
            ),
            ManagementDecision::Forward {
                output_signature: "u"
            }
        );

        let ordinary = Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 96, ByteOrder::Little)
                .path("/org/freedesktop/portal/desktop")
                .interface("org.freedesktop.portal.Desktop")
                .member("Open")
                .destination(name)
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        assert!(!policy.allows_client_call(name, ordinary.header(), context));
        policy.add_client_call_rule(
            MessageRule::new(
                NamePattern::new(NamePatternKind::Exact, name).unwrap(),
                None,
                Some(String::from("org.freedesktop.portal.Desktop")),
                Some(String::from("Open")),
            )
            .unwrap(),
        );
        assert!(policy.allows_client_call(name, ordinary.header(), context));
        let unrelated_method = Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 97, ByteOrder::Little)
                .path("/org/freedesktop/portal/desktop")
                .interface("org.freedesktop.portal.Desktop")
                .member("Close")
                .destination(name)
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        assert!(!policy.allows_client_call(name, unrelated_method.header(), context));

        let ownership = request(98, "RequestName", "su", name);
        assert_eq!(
            policy.authorize_management_call(
                ownership.header(),
                &BusManagementCall::new("RequestName", "su", Some(name.to_owned())),
                &mut session,
                context,
            ),
            ManagementDecision::Deny
        );
        let wrong_signature = request(99, "StartServiceByName", "s", name);
        assert_eq!(
            policy.authorize_management_call(
                wrong_signature.header(),
                &BusManagementCall::new("StartServiceByName", "s", Some(name.to_owned())),
                &mut session,
                context,
            ),
            ManagementDecision::InvalidRequest
        );
    }

    #[test]
    fn activation_start_and_list_rules_are_independent_and_backend_scoped() {
        let namespace = NamePattern::new(NamePatternKind::Namespace, "org.example.Helper").unwrap();
        let exact = NamePattern::new(NamePatternKind::Exact, "org.example.Visible").unwrap();
        let mut policy = Policy::new();
        let start = ActivationRule::new(namespace, Some(String::from("host"))).unwrap();
        let list = ActivationRule::new(exact, Some(String::from("container"))).unwrap();
        policy.add_activation_start(start.clone());
        policy.add_activation_start(start);
        policy.add_activation_list(list.clone());
        policy.add_activation_list(list);

        assert!(policy.allows_activation_start("org.example.Helper", "host"));
        assert!(policy.allows_activation_start("org.example.Helper.Child", "host"));
        assert!(!policy.allows_activation_start("org.example.Helper2", "host"));
        assert!(!policy.allows_activation_start("org.example.Helper", "container"));
        assert!(policy.allows_activation_list("org.example.Visible", "container"));
        assert!(!policy.allows_activation_list("org.example.Visible", "host"));
        assert!(!policy.allows_activation_start("org.example.Visible", "container"));
        assert!(!policy.allows_activation_list("org.example.Helper", "host"));
        assert_eq!(
            policy.filter_activatable_names(
                [
                    "org.example.Visible",
                    "org.example.Visible",
                    "org.example.Helper",
                ],
                "container",
            ),
            vec![String::from("org.example.Visible")]
        );

        let router = Router::new(
            [String::from("host"), String::from("container")],
            Some(String::from("host")),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        assert!(policy.validate_activation_backends(&router).is_ok());
        let invalid = ActivationRule::new(
            NamePattern::new(NamePatternKind::Exact, "org.example.Missing").unwrap(),
            Some(String::from("missing")),
        )
        .unwrap();
        policy.add_activation_list(invalid);
        assert!(matches!(
            policy.validate_activation_backends(&router),
            Err(PolicyError::UnknownBackend(name)) if name == "missing"
        ));
    }

    #[test]
    fn unique_call_rule_does_not_authorize_backend_initiated_calls() {
        let owners = OwnerTracker::new(8).unwrap();
        let context = context(&owners);
        let mut policy = Policy::new();
        policy.add_client_call_rule(
            MessageRule::new(PolicyNameSelector::Unique, None, None, None).unwrap(),
        );
        let outgoing = Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 9, ByteOrder::Little)
                .path("/org/example/Service")
                .interface("org.example.Service")
                .member("Ping")
                .destination(":1.42")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        let incoming = Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 10, ByteOrder::Little)
                .path("/org/example/Service")
                .interface("org.example.Service")
                .member("Callback")
                .sender(":1.42")
                .destination(":1.10")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        assert!(policy.allows_client_call(":1.42", outgoing.header(), context));
        assert!(!policy.allows_backend_inbound(incoming.header(), context_for_client(&owners)));
    }

    #[test]
    fn session_match_rule_reservations_are_bounded() {
        let mut session = SessionPolicyState::default();
        let rule = MatchRule::parse("type='signal'").unwrap();

        for _ in 0..512 {
            assert!(session.reserve_subscription());
        }
        assert!(!session.reserve_subscription());

        for _ in 0..512 {
            session.cancel_subscription_reservation();
        }
        for _ in 0..512 {
            assert!(session.register_subscription(rule.clone()));
        }
        assert!(!session.register_subscription(rule.clone()));

        let mut mixed = SessionPolicyState::default();
        for _ in 0..510 {
            assert!(mixed.register_subscription(rule.clone()));
        }
        assert!(mixed.reserve_subscription());
        assert!(mixed.reserve_subscription());
        mixed.cancel_subscription_reservation();
        assert!(mixed.register_subscription(rule.clone()));
        assert!(!mixed.reserve_subscription());
        assert!(mixed.register_reserved_subscription(rule));
        assert_eq!(mixed.subscription_count(), 512);
    }

    #[test]
    fn disconnected_peer_visibility_can_be_forgotten() {
        let mut session = SessionPolicyState::default();
        session.observe_peer(":1.42").unwrap();
        assert!(session.knows_peer(":1.42"));

        session.forget_peer(":1.42");

        assert!(!session.knows_peer(":1.42"));
    }

    #[test]
    fn peer_rules_match_well_known_and_unique_destinations_with_exact_headers() {
        let owners = peer_owners();
        let peers = PeerRegistry::new();
        let _launcher = peers.register("host", ":1.10").unwrap();
        let _client = peers.register("host", ":1.11").unwrap();
        let sender = EndpointIdentity::resolve("host", ":1.11", None, &owners, None).unwrap();
        let destination = EndpointIdentity::resolve("host", ":1.10", None, &owners, None).unwrap();
        let context = peer_context(&owners, &peers, &sender, ":1.11", "host");
        let mut policy = Policy::new();
        policy.add_peer_method_call_rule(launcher_peer_rule());

        for name in ["org.example.Launcher", ":1.10"] {
            let frame = peer_frame(MessageKind::MethodCall, name, "Launch", "s");
            assert!(policy.allows_peer_message(&sender, &destination, frame.header(), context));
        }

        for frame in [
            peer_frame(MessageKind::MethodCall, ":1.10", "Start", "s"),
            peer_frame(MessageKind::MethodCall, ":1.10", "Launch", "u"),
            Frame::parse(
                MessageBuilder::new(MessageKind::MethodCall, 121, ByteOrder::Little)
                    .path("/org/example/Other")
                    .interface("org.example.Launcher1")
                    .member("Launch")
                    .destination(":1.10")
                    .signature("s")
                    .body(MessageBuilder::encode_string("payload", ByteOrder::Little).unwrap())
                    .build()
                    .unwrap(),
                1024,
            )
            .unwrap(),
            Frame::parse(
                MessageBuilder::new(MessageKind::MethodCall, 122, ByteOrder::Little)
                    .path("/org/example/Launcher")
                    .interface("org.example.Other1")
                    .member("Launch")
                    .destination(":1.10")
                    .signature("s")
                    .body(MessageBuilder::encode_string("payload", ByteOrder::Little).unwrap())
                    .build()
                    .unwrap(),
                1024,
            )
            .unwrap(),
        ] {
            assert!(!policy.allows_peer_message(&sender, &destination, frame.header(), context));
        }
    }

    #[test]
    fn peer_rules_fail_closed_for_owner_transfer_incomplete_snapshot_scope_and_backend() {
        let mut owners = peer_owners();
        let peers = PeerRegistry::new();
        let isolated_peers = PeerRegistry::new();
        let _launcher = peers.register("host", ":1.10").unwrap();
        let _client = peers.register("host", ":1.11").unwrap();
        let sender = EndpointIdentity::resolve("host", ":1.11", None, &owners, None).unwrap();
        let destination = EndpointIdentity::resolve("host", ":1.10", None, &owners, None).unwrap();
        let frame = peer_frame(
            MessageKind::MethodCall,
            "org.example.Launcher",
            "Launch",
            "s",
        );
        let mut policy = Policy::new();
        policy.add_peer_method_call_rule(launcher_peer_rule());

        let isolated = peer_context(&owners, &isolated_peers, &sender, ":1.11", "host");
        assert!(!policy.allows_peer_message(&sender, &destination, frame.header(), isolated));
        let wrong_backend = peer_context(&owners, &peers, &sender, ":1.11", "container");
        assert!(!policy.allows_peer_message(&sender, &destination, frame.header(), wrong_backend));
        assert!(
            policy
                .resolve_peer_endpoint(
                    ":1.99",
                    peer_context(&owners, &peers, &sender, ":1.11", "host")
                )
                .is_none()
        );

        owners
            .observe_change(NameOwnerChange::new(
                "org.example.Launcher",
                Some(String::from(":1.10")),
                Some(String::from(":1.12")),
            ))
            .unwrap();
        let transferred_context = peer_context(&owners, &peers, &sender, ":1.11", "host");
        assert!(
            policy
                .resolve_peer_endpoint("org.example.Launcher", transferred_context)
                .is_none()
        );
        let transferred_destination =
            EndpointIdentity::resolve("host", ":1.10", None, &owners, None).unwrap();
        assert!(!policy.allows_peer_message(
            &sender,
            &transferred_destination,
            frame.header(),
            transferred_context
        ));

        owners.begin_snapshot().unwrap();
        let incomplete = EndpointIdentity::resolve("host", ":1.11", None, &owners, None).unwrap();
        let incomplete_context = peer_context(&owners, &peers, &incomplete, ":1.11", "host");
        assert!(
            policy
                .resolve_peer_endpoint("org.example.Launcher", incomplete_context)
                .is_none()
        );
        assert!(!policy.allows_peer_message(
            &incomplete,
            &destination,
            frame.header(),
            incomplete_context
        ));
    }

    #[test]
    fn registered_peer_messages_cannot_fall_back_to_talk_or_own() {
        let owners = peer_owners();
        let peers = PeerRegistry::new();
        let _launcher = peers.register("host", ":1.10").unwrap();
        let _client = peers.register("host", ":1.11").unwrap();
        let destination = EndpointIdentity::resolve("host", ":1.10", None, &owners, None).unwrap();
        let context = peer_context(&owners, &peers, &destination, ":1.10", "host");
        let call = Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 130, ByteOrder::Little)
                .path("/org/example/Launcher")
                .interface("org.example.Launcher1")
                .member("Launch")
                .sender(":1.11")
                .destination("org.example.Launcher")
                .signature("s")
                .body(MessageBuilder::encode_string("payload", ByteOrder::Little).unwrap())
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        let mut policy = Policy::new();
        policy
            .add_access(AccessLevel::Talk, PolicyNameSelector::Unique)
            .unwrap();
        policy
            .add_own(NamePattern::new(NamePatternKind::Exact, "org.example.Launcher").unwrap())
            .unwrap();
        assert!(!policy.allows_backend_inbound(call.header(), context));

        policy.add_peer_method_call_rule(launcher_peer_rule());
        assert!(policy.allows_backend_inbound(call.header(), context));
    }

    #[test]
    fn incomplete_owner_snapshot_cannot_fall_back_for_registered_peer_messages() {
        let mut owners = peer_owners();
        let peers = PeerRegistry::new();
        let _launcher = peers.register("host", ":1.10").unwrap();
        let _client = peers.register("host", ":1.11").unwrap();
        owners.begin_snapshot().unwrap();

        let sender = EndpointIdentity::resolve("host", ":1.11", None, &owners, None).unwrap();
        let destination = EndpointIdentity::resolve("host", ":1.10", None, &owners, None).unwrap();
        let context = peer_context(&owners, &peers, &destination, ":1.10", "host");
        let call = inbound_frame(InboundFrameSpec {
            serial: 131,
            kind: MessageKind::MethodCall,
            sender: String::from(":1.11"),
            destination: String::from(":1.10"),
            path: String::from("/org/example/Launcher"),
            interface: String::from("org.example.Launcher1"),
            member: String::from("Launch"),
        });
        let mut policy = Policy::new();
        policy
            .add_access(AccessLevel::Talk, PolicyNameSelector::Unique)
            .unwrap();
        policy.add_peer_method_call_rule(launcher_peer_rule());

        assert!(policy.resolve_peer_endpoint(":1.11", context).is_some());
        assert!(!policy.allows_peer_message(&sender, &destination, call.header(), context,));
        assert!(!policy.allows_backend_inbound(call.header(), context));
        assert!(!policy.allows_client_unicast_signal(":1.10", context));
        assert!(!policy.allows_client_unicast_signal("org.example.Launcher", context));
    }

    #[test]
    fn peer_unicast_signal_rules_match_direction_and_signature() {
        let owners = peer_owners();
        let peers = PeerRegistry::new();
        let _launcher = peers.register("host", ":1.10").unwrap();
        let _client = peers.register("host", ":1.11").unwrap();
        let sender = EndpointIdentity::resolve("host", ":1.10", None, &owners, None).unwrap();
        let destination = EndpointIdentity::resolve("host", ":1.11", None, &owners, None).unwrap();
        let context = peer_context(&owners, &peers, &sender, ":1.10", "host");
        let rule = PeerMessageRule::new(
            NamePattern::new(NamePatternKind::Exact, "org.example.Launcher").unwrap(),
            ClientDestinationSelector::Unique,
            None,
            "org.example.Launcher1",
            "ProcessExited",
        )
        .unwrap()
        .with_signature(Some(String::from("uu")))
        .unwrap();
        let mut policy = Policy::new();
        policy.add_peer_unicast_signal_rule(rule);
        let signal = peer_frame(MessageKind::Signal, ":1.11", "ProcessExited", "uu");
        assert!(policy.allows_peer_message(&sender, &destination, signal.header(), context));
        let wrong_signature = peer_frame(MessageKind::Signal, ":1.11", "ProcessExited", "u");
        assert!(!policy.allows_peer_message(
            &sender,
            &destination,
            wrong_signature.header(),
            context
        ));
    }
}
