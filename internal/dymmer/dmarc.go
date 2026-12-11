package dymmer

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
)

// Report is one DMARC aggregate report, as Dymmer takes it.
type Report struct {
	Domain        string  `json:"domain"`
	Organization  string  `json:"organization"`
	ReporterEmail *string `json:"reporter_email"`
	ReportID      string  `json:"report_id"`
	Begin         string  `json:"begin"`
	End           string  `json:"end"`
	Policy        Policy  `json:"policy"`
	Rows          []Row   `json:"rows"`
	// Verified says that the mail that carried it proves who sent it; Signer is the domain that proves it.
	Verified bool    `json:"verified"`
	Signer   *string `json:"signer"`
}

// Policy is what the domain had published.
type Policy struct {
	P     string `json:"p"`
	SP    string `json:"sp,omitempty"`
	ADKIM string `json:"adkim,omitempty"`
	ASPF  string `json:"aspf,omitempty"`
	Pct   *int   `json:"pct,omitempty"`
}

// Row is what happened to the messages of one origin.
type Row struct {
	SourceIP     string       `json:"source_ip"`
	Count        int          `json:"count"`
	Disposition  string       `json:"disposition"`
	DKIM         string       `json:"dkim"`
	SPF          string       `json:"spf"`
	HeaderFrom   *string      `json:"header_from"`
	EnvelopeFrom *string      `json:"envelope_from"`
	AuthDKIM     []AuthResult `json:"auth_dkim"`
	AuthSPF      []AuthResult `json:"auth_spf"`
}

// AuthResult is one check of DKIM or SPF.
type AuthResult struct {
	Domain   string `json:"domain"`
	Selector string `json:"selector,omitempty"`
	Result   string `json:"result"`
}

// DepositResult is what Dymmer did with one report.
type DepositResult struct {
	Result string `json:"result"`
	Reason string `json:"reason"`
}

// DepositDMARC gives Dymmer some reports and says what it did with each one.
func (c *Client) DepositDMARC(ctx context.Context, reports []Report) ([]DepositResult, error) {
	body, err := json.Marshal(map[string]any{"reports": reports})
	if err != nil {
		return nil, err
	}
	var answer struct {
		Status  string          `json:"status"`
		Results []DepositResult `json:"results"`
	}
	if err := c.do(ctx, http.MethodPut, "/internal/v1/mail_servers/dmarc_reports", body, &answer); err != nil {
		return nil, err
	}
	if answer.Status != "ok" || len(answer.Results) != len(reports) {
		return nil, errors.New("Dymmer did not answer for every report")
	}
	return answer.Results, nil
}
