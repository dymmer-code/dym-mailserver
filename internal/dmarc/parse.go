// Package dmarc turns the DMARC aggregate reports of a mailbox into what Dymmer takes. Anybody can write to that
// mailbox: only the mail itself says who sent a report, never what its XML says.
package dmarc

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dymmer-code/dym-mailserver/internal/dymmer"
)

const (
	maxXML    = 10 << 20 // what an attachment may expand to
	maxRows   = 500      // lines of a report, which is Dymmer's limit: more is refused, never cut
	maxAuth   = 8
	maxDepth  = 5
	maxPerBox = 3 // attachments of a message that are read
)

var dtd = regexp.MustCompile(`(?i)<!\s*(DOCTYPE|ENTITY)`)

var errTooBig = fmt.Errorf("an attachment expands to more than %d bytes", maxXML)

// attachments are the XML documents of a message: gzip, zip or plain.
func attachments(raw []byte) ([][]byte, error) {
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, errors.New("the message cannot be read")
	}
	var found [][]byte
	var walk func(kind, encoding string, body io.Reader, depth int) error
	walk = func(kind, encoding string, body io.Reader, depth int) error {
		media, params, _ := mime.ParseMediaType(kind)
		if strings.HasPrefix(media, "multipart/") {
			parts := multipart.NewReader(body, params["boundary"])
			for depth < maxDepth && len(found) < maxPerBox {
				part, err := parts.NextRawPart()
				if err != nil {
					return nil
				}
				if err := walk(part.Header.Get("Content-Type"), part.Header.Get("Content-Transfer-Encoding"), part, depth+1); err != nil {
					return err
				}
			}
			return nil
		}
		switch strings.ToLower(strings.TrimSpace(encoding)) {
		case "base64":
			body = base64.NewDecoder(base64.StdEncoding, body)
		case "quoted-printable":
			body = quotedprintable.NewReader(body)
		}
		payload, err := io.ReadAll(body)
		if err != nil {
			return nil // a broken part is not a report
		}
		document, err := expand(payload)
		if err == nil && document != nil && len(found) < maxPerBox {
			found = append(found, document)
		}
		return err
	}
	err = walk(message.Header.Get("Content-Type"), message.Header.Get("Content-Transfer-Encoding"), message.Body, 0)
	return found, err
}

// expand gives the XML of a payload, nil if it is not one; the only error is that it is too big.
func expand(payload []byte) ([]byte, error) {
	var stream io.Reader
	switch {
	case bytes.HasPrefix(payload, []byte("\x1f\x8b")):
		inflater, err := gzip.NewReader(bytes.NewReader(payload))
		if err != nil {
			return nil, nil
		}
		inflater.Multistream(false)
		stream = inflater
	case bytes.HasPrefix(payload, []byte("PK")):
		archive, err := zip.NewReader(bytes.NewReader(payload), int64(len(payload)))
		if err != nil || len(archive.File) == 0 {
			return nil, nil
		}
		file, err := archive.File[0].Open()
		if err != nil {
			return nil, nil
		}
		defer file.Close()
		stream = file
	default:
		start := bytes.TrimLeft(payload, " \t\r\n")
		if !bytes.HasPrefix(start, []byte("<?xml")) && !bytes.HasPrefix(start, []byte("<feedback")) {
			return nil, nil
		}
		stream = bytes.NewReader(payload)
	}
	document, err := io.ReadAll(io.LimitReader(stream, maxXML+1))
	if len(document) > maxXML {
		return nil, errTooBig
	}
	if err != nil {
		return nil, nil
	}
	return document, nil
}

type feedback struct {
	XMLName  xml.Name
	Metadata struct {
		Organization string `xml:"org_name"`
		Email        string `xml:"email"`
		ID           string `xml:"report_id"`
		Begin        string `xml:"date_range>begin"`
		End          string `xml:"date_range>end"`
	} `xml:"report_metadata"`
	Published *struct {
		Domain string `xml:"domain"`
		P      string `xml:"p"`
		SP     string `xml:"sp"`
		ADKIM  string `xml:"adkim"`
		ASPF   string `xml:"aspf"`
		Pct    string `xml:"pct"`
	} `xml:"policy_published"`
	Records []struct {
		Row *struct {
			SourceIP  string `xml:"source_ip"`
			Count     string `xml:"count"`
			Evaluated *struct {
				Disposition string `xml:"disposition"`
				DKIM        string `xml:"dkim"`
				SPF         string `xml:"spf"`
			} `xml:"policy_evaluated"`
		} `xml:"row"`
		HeaderFrom   string `xml:"identifiers>header_from"`
		EnvelopeFrom string `xml:"identifiers>envelope_from"`
		DKIM         []auth `xml:"auth_results>dkim"`
		SPF          []auth `xml:"auth_results>spf"`
	} `xml:"record"`
}

type auth struct {
	Domain   string `xml:"domain"`
	Selector string `xml:"selector"`
	Result   string `xml:"result"`
}

// parseReport gives the report of an XML document, still without saying who proves it.
func parseReport(data []byte) (dymmer.Report, error) {
	var none dymmer.Report
	if dtd.Match(data) {
		return none, errors.New("the XML has a DTD or entities")
	}
	var document feedback
	decoder := xml.NewDecoder(bytes.NewReader(data))
	decoder.CharsetReader = charset
	if decoder.Decode(&document) != nil {
		return none, errors.New("the XML cannot be read")
	}
	if document.XMLName.Local != "feedback" {
		return none, errors.New("it is not a DMARC aggregate report")
	}
	published, metadata := document.Published, document.Metadata
	if published == nil || trim(published.Domain) == "" || trim(published.P) == "" {
		return none, errors.New("the report publishes no domain or policy")
	}
	begin, errBegin := strconv.ParseInt(trim(metadata.Begin), 10, 64)
	end, errEnd := strconv.ParseInt(trim(metadata.End), 10, 64)
	if errBegin != nil || errEnd != nil {
		return none, errors.New("the period is not a time")
	}
	report := dymmer.Report{
		Domain: lower(published.Domain), Organization: trim(metadata.Organization), ReporterEmail: optional(trim(metadata.Email)),
		ReportID: trim(metadata.ID), Begin: iso(begin), End: iso(end),
		Policy: dymmer.Policy{P: lower(published.P), SP: lower(published.SP), ADKIM: lower(published.ADKIM), ASPF: lower(published.ASPF)},
	}
	if trim(published.Pct) != "" {
		pct, err := strconv.Atoi(trim(published.Pct))
		if err != nil {
			return none, errors.New("pct is not a number")
		}
		report.Policy.Pct = &pct
	}
	index := map[string]int{}
	for _, record := range document.Records {
		if record.Row == nil || record.Row.Evaluated == nil {
			return none, errors.New("a record has no row")
		}
		ip, errIP := netip.ParseAddr(trim(record.Row.SourceIP))
		count, errCount := strconv.Atoi(trim(record.Row.Count))
		if errIP != nil || errCount != nil || ip.Zone() != "" {
			return none, errors.New("a record has an address or a count that is not valid")
		}
		row := dymmer.Row{
			SourceIP: ip.String(), Count: count, Disposition: lower(record.Row.Evaluated.Disposition),
			DKIM: lower(record.Row.Evaluated.DKIM), SPF: lower(record.Row.Evaluated.SPF),
			HeaderFrom: optional(lower(record.HeaderFrom)), EnvelopeFrom: optional(lower(record.EnvelopeFrom)),
			AuthDKIM: []dymmer.AuthResult{}, AuthSPF: []dymmer.AuthResult{},
		}
		for _, item := range record.DKIM[:min(len(record.DKIM), maxAuth)] {
			row.AuthDKIM = append(row.AuthDKIM, dymmer.AuthResult{Domain: lower(item.Domain), Selector: trim(item.Selector), Result: lower(item.Result)})
		}
		for _, item := range record.SPF[:min(len(record.SPF), maxAuth)] {
			row.AuthSPF = append(row.AuthSPF, dymmer.AuthResult{Domain: lower(item.Domain), Result: lower(item.Result)})
		}
		// lines that say the same are added up
		key := fmt.Sprintf("%q", []string{row.SourceIP, row.Disposition, row.DKIM, row.SPF, lower(record.HeaderFrom), lower(record.EnvelopeFrom)})
		if i, seen := index[key]; seen {
			merged := &report.Rows[i]
			merged.Count += row.Count
			merged.AuthDKIM = union(merged.AuthDKIM, row.AuthDKIM)
			merged.AuthSPF = union(merged.AuthSPF, row.AuthSPF)
			continue
		}
		index[key] = len(report.Rows)
		report.Rows = append(report.Rows, row)
	}
	if len(report.Rows) == 0 {
		return none, errors.New("the report has no lines")
	}
	if len(report.Rows) > maxRows {
		return none, fmt.Errorf("the report has %d lines after merging, more than the %d that Dymmer takes", len(report.Rows), maxRows)
	}
	return report, nil
}

func union(into, from []dymmer.AuthResult) []dymmer.AuthResult {
	for _, item := range from {
		if len(into) < maxAuth && !slices.Contains(into, item) {
			into = append(into, item)
		}
	}
	return into
}

// charset reads the encodings other than UTF-8 that reports come in.
func charset(name string, input io.Reader) (io.Reader, error) {
	switch strings.ToLower(name) {
	case "us-ascii":
		return input, nil
	case "iso-8859-1", "latin1":
		content, err := io.ReadAll(input)
		if err != nil {
			return nil, err
		}
		runes := make([]rune, len(content))
		for i, b := range content {
			runes[i] = rune(b)
		}
		return strings.NewReader(string(runes)), nil
	}
	return nil, errors.New("unknown encoding")
}

func trim(s string) string  { return strings.TrimSpace(s) }
func lower(s string) string { return strings.ToLower(trim(s)) }

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func iso(stamp int64) string { return time.Unix(stamp, 0).UTC().Format("2006-01-02T15:04:05Z") }
