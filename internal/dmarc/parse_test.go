package dmarc

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func feedbackXML(domain, id string, records int) []byte {
	var lines strings.Builder
	for n := range records {
		fmt.Fprintf(&lines, `<record><row><source_ip>10.0.%d.%d</source_ip><count>%d</count><policy_evaluated><disposition>none</disposition>`+
			`<dkim>pass</dkim><spf>FAIL</spf></policy_evaluated></row><identifiers><header_from>%s</header_from></identifiers>`+
			`<auth_results><dkim><domain>%s</domain><selector>mail</selector><result>pass</result></dkim>`+
			`<spf><domain>%s</domain><result>fail</result></spf></auth_results></record>`, n/250, n%250+1, n+1, domain, domain, domain)
	}
	return fmt.Appendf(nil, `<?xml version="1.0"?><feedback><report_metadata><org_name>google.com</org_name>`+
		`<email>noreply-dmarc-support@google.com</email><report_id>%s</report_id>`+
		`<date_range><begin>1793500000</begin><end>1793586399</end></date_range></report_metadata>`+
		`<policy_published><domain>%s</domain><p>Quarantine</p><pct>25</pct><adkim>r</adkim></policy_published>%s</feedback>`,
		id, domain, lines.String())
}

func gzipped(data []byte) []byte {
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	w.Write(data)
	w.Close()
	return out.Bytes()
}

func zipped(data []byte) []byte {
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	f, _ := w.Create("r.xml")
	f.Write(data)
	w.Close()
	return out.Bytes()
}

// mail is a message with a text and one attachment, as Microsoft sends them.
func email(from string, payload []byte) []byte {
	return []byte("From: " + from + "\nTo: reports@x.test\nSubject: Report domain: example.com\nMIME-Version: 1.0\n" +
		"Content-Type: multipart/mixed; boundary=b\n\n--b\nContent-Type: text/plain\n\nReport attached\n--b\n" +
		"Content-Type: application/octet-stream\nContent-Transfer-Encoding: base64\n\n" +
		base64.StdEncoding.EncodeToString(payload) + "\n--b--\n")
}

func TestAReportBecomesTheJSONOfDymmer(t *testing.T) {
	report, err := parseReport(feedbackXML("example.com", "1", 2))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(report)
	want := `{"domain":"example.com","organization":"google.com","reporter_email":"noreply-dmarc-support@google.com",` +
		`"report_id":"1","begin":"2026-11-01T02:26:40Z","end":"2026-11-02T02:26:39Z",` +
		`"policy":{"p":"quarantine","adkim":"r","pct":25},"rows":[` +
		`{"source_ip":"10.0.0.1","count":1,"disposition":"none","dkim":"pass","spf":"fail","header_from":"example.com","envelope_from":null,` +
		`"auth_dkim":[{"domain":"example.com","selector":"mail","result":"pass"}],"auth_spf":[{"domain":"example.com","result":"fail"}]},` +
		`{"source_ip":"10.0.0.2","count":2,"disposition":"none","dkim":"pass","spf":"fail","header_from":"example.com","envelope_from":null,` +
		`"auth_dkim":[{"domain":"example.com","selector":"mail","result":"pass"}],"auth_spf":[{"domain":"example.com","result":"fail"}]}],` +
		`"verified":false,"signer":null}`
	if string(got) != want {
		t.Fatal(string(got))
	}
}

func TestLinesThatSayTheSameAreAddedUp(t *testing.T) {
	one := feedbackXML("example.com", "1", 1)
	_, record, _ := bytes.Cut(one, []byte("</policy_published>"))
	report, err := parseReport(bytes.Replace(one, []byte("</feedback>"), record, 1))
	if err != nil || len(report.Rows) != 1 || report.Rows[0].Count != 2 || len(report.Rows[0].AuthDKIM) != 1 {
		t.Fatal(report.Rows, err)
	}
}

func TestWhatCannotBeReadIsRefusedWithItsReason(t *testing.T) {
	swap := func(old, new string) []byte {
		return bytes.Replace(feedbackXML("example.com", "1", 1), []byte(old), []byte(new), 1)
	}
	for _, bad := range []struct {
		data []byte
		why  string
	}{
		{[]byte(`<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><feedback>&a;</feedback>`), "DTD"},
		{[]byte(`<!DOCTYPE feedback SYSTEM "file:///etc/passwd"><feedback/>`), "DTD"},
		{[]byte(`<?xml version="1.0"?><! ENTITY x "y"><feedback/>`), "DTD"},
		{[]byte(`not xml at all`), "cannot be read"},
		{[]byte(`<other/>`), "not a DMARC"},
		{[]byte(`<feedback><policy_published><domain>x.com</domain></policy_published></feedback>`), "policy"},
		{swap("<begin>1793500000</begin>", "<begin>soon</begin>"), "period"},
		{swap("<count>1</count>", "<count>many</count>"), "count"},
		{swap("10.0.0.1", "not-an-ip"), "address"},
		{swap("<pct>25</pct>", "<pct>x</pct>"), "pct"},
		{feedbackXML("example.com", "1", 0), "no lines"},
		{feedbackXML("example.com", "1", maxRows+1), "more than"},
	} {
		if _, err := parseReport(bad.data); err == nil || !strings.Contains(err.Error(), bad.why) {
			t.Fatal(bad.why, err)
		}
	}
}

func TestAReportInLatin1IsRead(t *testing.T) {
	data := bytes.Replace(feedbackXML("example.com", "1", 1), []byte(`<?xml version="1.0"?>`), []byte(`<?xml version="1.0" encoding="ISO-8859-1"?>`), 1)
	data = bytes.Replace(data, []byte("<org_name>google.com"), []byte("<org_name>Se\xf1al"), 1)
	if report, err := parseReport(data); err != nil || report.Organization != "Señal" {
		t.Fatal(report.Organization, err)
	}
}

func TestAttachments(t *testing.T) {
	document := feedbackXML("example.com", "1", 1)
	for name, message := range map[string][]byte{
		"gzip":  email("a@b.test", gzipped(document)),
		"zip":   email("a@b.test", zipped(document)),
		"plain": email("a@b.test", document),
		// Google sends the archive as the whole message, without parts
		"alone": []byte("From: a@b.test\r\nContent-Type: application/zip\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
			base64.StdEncoding.EncodeToString(zipped(document)) + "\r\n"),
	} {
		found, err := attachments(message)
		if err != nil || len(found) != 1 || !bytes.Equal(found[0], document) {
			t.Fatal(name, len(found), err)
		}
	}
	for name, message := range map[string][]byte{
		"a picture":   email("a@b.test", []byte("GIF89a...")),
		"broken gzip": email("a@b.test", []byte("\x1f\x8bbroken")),
		"only text":   []byte("From: a@b.test\n\nhello\n"),
	} {
		if found, err := attachments(message); err != nil || len(found) != 0 {
			t.Fatal(name, len(found), err)
		}
	}
	big := append([]byte("<?xml version=\"1.0\"?>"), bytes.Repeat([]byte(" "), maxXML)...)
	for name, payload := range map[string][]byte{"gzip": gzipped(big), "zip": zipped(big), "plain": big} {
		if _, err := attachments(email("a@b.test", payload)); err == nil {
			t.Fatal("a bomb was taken:", name)
		}
	}
}
