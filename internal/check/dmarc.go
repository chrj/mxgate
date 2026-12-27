package check

import (
	"context"
	"errors"
	"io"
	"strings"

	"github.com/emersion/go-msgauth/dkim"
	"github.com/emersion/go-msgauth/dmarc"

	"github.com/chrj/mxgate/internal/config"
	"github.com/chrj/mxgate/internal/message"
)

// DKIM checks the signatures of the message in r. It returns one result for
// each signature.
func (c Checker) DKIM(ctx context.Context, r io.Reader) ([]message.Result, error) {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	verifications, err := dkim.VerifyWithOptions(r, &dkim.VerifyOptions{
		LookupTXT:        c.lookupTXT(ctx),
		MaxVerifications: c.MaxDKIMSignatures,
	})
	if errors.Is(err, dkim.ErrTooManySignatures) {
		err = nil
	}

	results := make([]message.Result, 0, len(verifications))
	for _, v := range verifications {
		res := message.Result{Result: Pass, Domain: strings.ToLower(v.Domain)}
		switch {
		case v.Err == nil:
		case dkim.IsTempFail(v.Err):
			res.Result = TempError
		case dkim.IsPermFail(v.Err):
			res.Result = PermError
		default:
			res.Result = Fail
		}
		results = append(results, res)
	}
	return results, err
}

func (c Checker) lookupTXT(ctx context.Context) func(string) ([]string, error) {
	return func(name string) ([]string, error) { return c.Resolver.LookupTXT(ctx, name) }
}

// Policy is what the owner of a domain asks for if DMARC fails.
type Policy string

// The policies of RFC 7489.
const (
	PolicyNone       Policy = "none"
	PolicyQuarantine Policy = "quarantine"
	PolicyReject     Policy = "reject"
)

// DMARC checks whether spf or dkim speaks for the domain of the From header.
//
// The result is TempError if a check that failed for a temporary reason could
// change it. The policy is PolicyNone unless the domain publishes a stricter
// one. A domain without a readable record gets no policy.
func (c Checker) DMARC(ctx context.Context, from string, spf message.Result, dkimResults []message.Result) (message.Result, Policy) {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	domain, err := asciiDomain(from)
	if err != nil {
		return message.Result{Result: PermError, Domain: from}, PolicyNone
	}

	rec, policy, err := c.record(ctx, domain)
	switch {
	case errors.Is(err, dmarc.ErrNoPolicy):
		return message.Result{Result: None, Domain: domain}, PolicyNone
	case dmarc.IsTempFail(err):
		return message.Result{Result: TempError, Domain: domain}, PolicyNone
	case err != nil:
		return message.Result{Result: PermError, Domain: domain}, PolicyNone
	}

	result := Fail
	if aligned(spf.Domain, domain, rec.SPFAlignment) {
		result = better(result, spf.Result)
	}
	for _, d := range dkimResults {
		if aligned(d.Domain, domain, rec.DKIMAlignment) {
			result = better(result, d.Result)
		}
	}
	return message.Result{Result: result, Domain: domain}, policy
}

// record returns the DMARC record for domain, or else the one for its
// organizational domain, and the policy that applies to domain.
func (c Checker) record(ctx context.Context, domain string) (*dmarc.Record, Policy, error) {
	options := &dmarc.LookupOptions{LookupTXT: c.lookupTXT(ctx)}

	rec, err := dmarc.LookupWithOptions(domain, options)
	if err == nil {
		return rec, sampled(rec.Policy, rec.Percent), nil
	}
	org := config.OrgDomain(domain)
	if !errors.Is(err, dmarc.ErrNoPolicy) || org == domain {
		return nil, PolicyNone, err
	}

	rec, err = dmarc.LookupWithOptions(org, options)
	if err != nil {
		return nil, PolicyNone, err
	}
	policy := rec.SubdomainPolicy
	if policy == "" {
		policy = rec.Policy
	}
	return rec, sampled(policy, rec.Percent), nil
}

// sampled applies the pct tag. A domain that asks for its policy on a part of
// its mail is still in a test, so all of its mail gets the next weaker policy.
func sampled(p dmarc.Policy, percent *int) Policy {
	policy := Policy(p)
	if percent == nil || *percent == 100 {
		return policy
	}
	if policy == PolicyReject {
		return PolicyQuarantine
	}
	return PolicyNone
}

func aligned(domain, from string, mode dmarc.AlignmentMode) bool {
	domain, err := asciiDomain(domain)
	if err != nil || domain == "" {
		return false
	}
	if mode == dmarc.AlignmentStrict {
		return domain == from
	}
	return config.OrgDomain(domain) == config.OrgDomain(from)
}

// better returns the better one of a DMARC result and an SPF or DKIM result.
func better(current, result string) string {
	switch {
	case current == Pass || result == Pass:
		return Pass
	case current == TempError || result == TempError:
		return TempError
	default:
		return Fail
	}
}
