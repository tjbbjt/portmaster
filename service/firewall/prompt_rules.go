package firewall

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/safing/portmaster/base/log"
	"github.com/safing/portmaster/service/intel"
	"github.com/safing/portmaster/service/profile"
	"github.com/safing/portmaster/service/profile/endpoints"
)

// Detailed prompt answers, as sent by the prompt window.
//
// Format: "rule;<allow|block>;<scope>;<port|any>;<duration>"
//
//	scope:    domain-all (domain and subdomains), domain-exact, ip
//	port:     "port" limits the rule to the connection's protocol and port
//	duration: once, 5m, 1h, session (until Portmaster restarts), forever
const ruleChoicePrefix = "rule;"

const (
	ruleScopeDomainAll   = "domain-all"
	ruleScopeDomainExact = "domain-exact"
	ruleScopeIP          = "ip"

	ruleDurationOnce    = "once"
	ruleDuration5Min    = "5m"
	ruleDuration1Hour   = "1h"
	ruleDurationSession = "session"
	ruleDurationForever = "forever"
)

type ruleChoice struct {
	permit   bool
	scope    string
	withPort bool
	duration string
}

// parseRuleChoice parses a detailed prompt answer. It returns false if the
// answer is not a detailed answer or is invalid.
func parseRuleChoice(answer string) (*ruleChoice, bool) {
	if !strings.HasPrefix(answer, ruleChoicePrefix) {
		return nil, false
	}
	parts := strings.Split(strings.TrimPrefix(answer, ruleChoicePrefix), ";")
	if len(parts) != 4 {
		return nil, false
	}

	rc := &ruleChoice{}
	switch parts[0] {
	case "allow":
		rc.permit = true
	case "block":
		rc.permit = false
	default:
		return nil, false
	}

	switch parts[1] {
	case ruleScopeDomainAll, ruleScopeDomainExact, ruleScopeIP:
		rc.scope = parts[1]
	default:
		return nil, false
	}

	switch parts[2] {
	case "port":
		rc.withPort = true
	case "any":
		rc.withPort = false
	default:
		return nil, false
	}

	switch parts[3] {
	case ruleDurationOnce, ruleDuration5Min, ruleDuration1Hour, ruleDurationSession, ruleDurationForever:
		rc.duration = parts[3]
	default:
		return nil, false
	}

	return rc, true
}

// isPermittingAnswer returns whether the given prompt answer allows the connection.
func isPermittingAnswer(answer string) bool {
	switch answer {
	case allowDomainAll, allowDomainDistinct, allowIP, allowServingIP, allowOnce:
		return true
	}
	if rc, ok := parseRuleChoice(answer); ok {
		return rc.permit
	}
	return false
}

// buildRuleFromChoice builds an endpoint rule string, e.g. "+ .example.com 6/443".
func buildRuleFromChoice(rc *ruleChoice, entity *intel.Entity, inbound bool) (string, error) {
	sign := "-"
	if rc.permit {
		sign = "+"
	}

	var target string
	switch {
	case rc.scope == ruleScopeDomainAll && entity.Domain != "" && !inbound:
		target = "." + strings.TrimSuffix(entity.Domain, ".")
	case rc.scope == ruleScopeDomainExact && entity.Domain != "" && !inbound:
		target = strings.TrimSuffix(entity.Domain, ".")
	case entity.IP != nil:
		// IP scope, or a domain scope for a connection without domain.
		target = entity.IP.String()
	default:
		return "", fmt.Errorf("connection has neither a domain nor an IP")
	}

	rule := sign + " " + target
	if rc.withPort && entity.Protocol > 0 {
		// Rules match against the destination port (for incoming
		// connections, that is the local port).
		port := entity.DstPort()
		if port > 0 {
			rule += fmt.Sprintf(" %d/%d", entity.Protocol, port)
		} else {
			rule += fmt.Sprintf(" %d", entity.Protocol)
		}
	}

	// Validate.
	if _, err := endpoints.ParseEndpoints([]string{rule}); err != nil {
		return "", fmt.Errorf("invalid rule %q: %w", rule, err)
	}
	return rule, nil
}

// saveRuleChoice applies a detailed prompt answer: nothing for "once", a
// temporary rule for timed durations, or a permanent profile rule.
func saveRuleChoice(p *profile.Profile, entity *intel.Entity, inbound bool, rc *ruleChoice) error {
	if rc.duration == ruleDurationOnce {
		return nil
	}

	rule, err := buildRuleFromChoice(rc, entity, inbound)
	if err != nil {
		return err
	}

	switch rc.duration {
	case ruleDuration5Min:
		return addTempRule(p.ScopedID(), inbound, rule, 5*time.Minute)
	case ruleDuration1Hour:
		return addTempRule(p.ScopedID(), inbound, rule, time.Hour)
	case ruleDurationSession:
		return addTempRule(p.ScopedID(), inbound, rule, 0)
	}

	// Forever: save to the profile.
	promptSavingLock.Lock()
	defer promptSavingLock.Unlock()

	if p.IsOutdated() {
		p, err = profile.GetLocalProfile(p.ID, nil, nil)
		if err != nil {
			return err
		}
	}
	if inbound {
		p.AddServiceEndpoint(rule)
		log.Infof("filter: added incoming rule to profile %s: %q", p, rule)
	} else {
		p.AddEndpoint(rule)
		log.Infof("filter: added outgoing rule to profile %s: %q", p, rule)
	}
	return nil
}

// Temporary rules are kept in memory only and are lost when Portmaster
// restarts. They are checked before a prompt would be shown, so they only
// apply where no permanent rule decided the connection.

type tempRule struct {
	profileKey string
	inbound    bool
	rule       string
	endpoints  endpoints.Endpoints
	expires    time.Time // Zero means until restart.
}

var tempRules struct {
	sync.Mutex
	list []*tempRule
}

func addTempRule(profileKey string, inbound bool, rule string, duration time.Duration) error {
	eps, err := endpoints.ParseEndpoints([]string{rule})
	if err != nil {
		return err
	}

	tr := &tempRule{
		profileKey: profileKey,
		inbound:    inbound,
		rule:       rule,
		endpoints:  eps,
	}
	if duration > 0 {
		tr.expires = time.Now().Add(duration)
	}

	tempRules.Lock()
	defer tempRules.Unlock()
	// Newest rules first, so they take precedence.
	tempRules.list = append([]*tempRule{tr}, tempRules.list...)

	if duration > 0 {
		log.Infof("filter: added temporary rule for %s (expires in %s): %q", profileKey, duration, rule)
	} else {
		log.Infof("filter: added temporary rule for %s (until restart): %q", profileKey, rule)
	}
	return nil
}

// matchTempRules checks the temporary rules for the given profile and
// connection. It returns the matching rule, if any.
func matchTempRules(ctx context.Context, profileKey string, inbound bool, entity *intel.Entity) (result endpoints.EPResult, rule string) {
	tempRules.Lock()
	defer tempRules.Unlock()

	now := time.Now()
	kept := tempRules.list[:0]
	result = endpoints.NoMatch
	for _, tr := range tempRules.list {
		// Remove expired rules.
		if !tr.expires.IsZero() && now.After(tr.expires) {
			continue
		}
		kept = append(kept, tr)

		if result != endpoints.NoMatch ||
			tr.profileKey != profileKey ||
			tr.inbound != inbound {
			continue
		}
		if r, _ := tr.endpoints.Match(ctx, entity); r == endpoints.Permitted || r == endpoints.Denied {
			result = r
			rule = tr.rule
		}
	}
	// Clear references of removed rules.
	for i := len(kept); i < len(tempRules.list); i++ {
		tempRules.list[i] = nil
	}
	tempRules.list = kept

	return result, rule
}
