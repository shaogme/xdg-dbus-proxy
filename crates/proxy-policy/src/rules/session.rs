use std::collections::HashSet;

use dbus_wire::{MatchMessage, MatchRule};

use super::{
    PolicyError,
    validation::{RegisteredMatch, RuleValidation},
};

const MAX_MATCH_RULES_PER_SESSION: usize = 512;

#[derive(Clone, Debug, Default)]
pub struct SessionPolicyState {
    hello_received: bool,
    match_rules: Vec<RegisteredMatch>,
    reserved_match_rules: usize,
    visible_peer_names: HashSet<String>,
}

impl SessionPolicyState {
    pub(super) fn receive_hello(&mut self) -> bool {
        if self.hello_received {
            return false;
        }
        self.hello_received = true;
        true
    }

    pub fn observe_peer(&mut self, unique_name: impl Into<String>) -> Result<(), PolicyError> {
        let unique_name = unique_name.into();
        if !RuleValidation::valid_unique_name(&unique_name) {
            return Err(PolicyError::InvalidPeerName);
        }
        self.visible_peer_names.insert(unique_name);
        Ok(())
    }

    pub fn forget_peer(&mut self, unique_name: &str) {
        self.visible_peer_names.remove(unique_name);
    }

    pub fn knows_peer(&self, unique_name: &str) -> bool {
        self.visible_peer_names.contains(unique_name)
    }

    pub fn has_matching_subscription(&self, message: MatchMessage<'_>) -> bool {
        self.match_rules
            .iter()
            .any(|registered| registered.rule.matches(message))
    }

    pub fn has_matching_subscription_with_sender_names(
        &self,
        message: MatchMessage<'_>,
        sender_names: &[&str],
    ) -> bool {
        self.match_rules.iter().any(|registered| {
            registered
                .rule
                .matches_with_sender_names(message, sender_names)
        })
    }

    pub fn subscription_count(&self) -> usize {
        self.match_rules.len()
    }

    pub fn subscription_limit(&self) -> usize {
        MAX_MATCH_RULES_PER_SESSION
    }

    pub fn reserve_subscription(&mut self) -> bool {
        if self
            .match_rules
            .len()
            .saturating_add(self.reserved_match_rules)
            >= MAX_MATCH_RULES_PER_SESSION
        {
            return false;
        }
        self.reserved_match_rules += 1;
        true
    }

    pub fn cancel_subscription_reservation(&mut self) {
        self.reserved_match_rules = self.reserved_match_rules.saturating_sub(1);
    }

    pub fn register_subscription(&mut self, rule: MatchRule) -> bool {
        if self
            .match_rules
            .len()
            .saturating_add(self.reserved_match_rules)
            >= MAX_MATCH_RULES_PER_SESSION
        {
            return false;
        }
        self.match_rules.push(RegisteredMatch { rule });
        true
    }

    pub fn register_reserved_subscription(&mut self, rule: MatchRule) -> bool {
        if self.reserved_match_rules == 0 {
            return false;
        }
        self.reserved_match_rules -= 1;
        self.match_rules.push(RegisteredMatch { rule });
        true
    }

    pub fn has_subscription(&self, rule: &MatchRule) -> bool {
        self.match_rules
            .iter()
            .any(|registered| registered.rule == *rule)
    }

    pub fn remove_subscription(&mut self, rule: &MatchRule) -> bool {
        let Some(index) = self
            .match_rules
            .iter()
            .position(|registered| registered.rule == *rule)
        else {
            return false;
        };
        self.match_rules.remove(index);
        true
    }
}
