package firewall

import "testing"

func TestParseRuleChoice(t *testing.T) {
	valid := map[string]ruleChoice{
		"rule;allow;domain-all;any;forever": {permit: true, scope: ruleScopeDomainAll, withPort: false, duration: ruleDurationForever},
		"rule;block;domain-exact;port;5m":   {permit: false, scope: ruleScopeDomainExact, withPort: true, duration: ruleDuration5Min},
		"rule;allow;ip;port;1h":             {permit: true, scope: ruleScopeIP, withPort: true, duration: ruleDuration1Hour},
		"rule;block;ip;any;session":         {permit: false, scope: ruleScopeIP, withPort: false, duration: ruleDurationSession},
		"rule;allow;domain-all;any;once":    {permit: true, scope: ruleScopeDomainAll, withPort: false, duration: ruleDurationOnce},
	}
	for answer, want := range valid {
		got, ok := parseRuleChoice(answer)
		if !ok {
			t.Errorf("%q: expected valid", answer)
			continue
		}
		if *got != want {
			t.Errorf("%q: got %+v, want %+v", answer, *got, want)
		}
	}

	invalid := []string{
		"",
		"allow-domain-all",
		"rule;",
		"rule;maybe;ip;any;once",
		"rule;allow;country;any;once",
		"rule;allow;ip;some;once",
		"rule;allow;ip;any;1d",
		"rule;allow;ip;any;once;extra",
	}
	for _, answer := range invalid {
		if _, ok := parseRuleChoice(answer); ok {
			t.Errorf("%q: expected invalid", answer)
		}
	}
}

func TestIsPermittingAnswer(t *testing.T) {
	permitting := []string{allowDomainAll, allowDomainDistinct, allowIP, allowServingIP, allowOnce, "rule;allow;ip;any;once"}
	for _, a := range permitting {
		if !isPermittingAnswer(a) {
			t.Errorf("%q: expected permitting", a)
		}
	}
	denying := []string{blockDomainAll, blockDomainDistinct, blockIP, blockServingIP, blockOnce, cancelPrompt, "", "rule;block;ip;any;forever", "rule;bad"}
	for _, a := range denying {
		if isPermittingAnswer(a) {
			t.Errorf("%q: expected not permitting", a)
		}
	}
}
