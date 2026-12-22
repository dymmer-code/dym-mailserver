package drafts

import (
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"unicode/utf8"

	"github.com/dymmer-code/dym-mailserver/internal/dymmer"
)

const maxDepth = 5

// parse reads the message Rspamd accepted: what it says about it, its subject and its two bodies.
func parse(raw string) (dymmer.Draft, string, error) {
	var draft dymmer.Draft
	message, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		return draft, "", err
	}
	one := func(name string) string {
		if values := message.Header[name]; len(values) == 1 {
			return strings.TrimSpace(values[0])
		}
		return ""
	}
	draft.Address = one("X-Dymmer-Draft-Address")
	draft.Sender = one("X-Dymmer-Draft-Sender")
	draft.ID = one("Message-Id")

	decoder := mime.WordDecoder{CharsetReader: func(charset string, input io.Reader) (io.Reader, error) {
		content, err := io.ReadAll(input)
		if err != nil {
			return nil, err
		}
		text, err := toUTF8(charset, content)
		return strings.NewReader(text), err
	}}
	if draft.Subject, err = decoder.DecodeHeader(message.Header.Get("Subject")); err != nil {
		return draft, "", err
	}
	err = walk(&draft, message.Header.Get("Content-Type"), message.Header.Get("Content-Transfer-Encoding"),
		"", message.Body, 0)
	return draft, one("X-Dymmer-Draft-Seal"), err
}

func walk(draft *dymmer.Draft, contentType, encoding, disposition string, body io.Reader, depth int) error {
	if depth > maxDepth {
		return errors.New("too many parts inside parts")
	}
	kind, params, err := mime.ParseMediaType(contentType)
	if contentType == "" {
		kind, params, err = "text/plain", nil, nil
	}
	if err != nil {
		return err
	}
	if strings.HasPrefix(kind, "multipart/") {
		parts := multipart.NewReader(body, params["boundary"])
		for {
			part, err := parts.NextRawPart()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}
			if err := walk(draft, part.Header.Get("Content-Type"), part.Header.Get("Content-Transfer-Encoding"),
				part.Header.Get("Content-Disposition"), part, depth+1); err != nil {
				return err
			}
		}
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(disposition)), "attachment") ||
		(kind != "text/plain" && kind != "text/html") {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "base64":
		body = base64.NewDecoder(base64.StdEncoding, body)
	case "quoted-printable":
		body = quotedprintable.NewReader(body)
	}
	content, err := io.ReadAll(io.LimitReader(body, maxMessage))
	if err != nil {
		return err
	}
	text, err := toUTF8(params["charset"], content)
	if err != nil {
		return err
	}
	text = strings.TrimRight(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	if kind == "text/html" && draft.HTML == "" {
		draft.HTML = text
	} else if kind == "text/plain" && draft.Text == "" {
		draft.Text = text
	}
	return nil
}

// The 32 characters where windows-1252 differs from latin-1.
var windows1252 = []rune("€\u0081‚ƒ„…†‡ˆ‰Š‹Œ\u008dŽ\u008f\u0090‘’“”•–—˜™š›œ\u009džŸ")

func toUTF8(charset string, content []byte) (string, error) {
	switch strings.ToLower(charset) {
	case "", "utf-8", "us-ascii":
		if !utf8.Valid(content) {
			return "", errors.New("the text is not UTF-8")
		}
		return string(content), nil
	case "iso-8859-1", "iso-8859-15", "windows-1252":
		var out strings.Builder
		for _, b := range content {
			r := rune(b)
			if b >= 0x80 && b <= 0x9f {
				r = windows1252[b-0x80]
			}
			// The only letters of latin-9 that these texts are likely to hold
			if strings.EqualFold(charset, "iso-8859-15") && b == 0xa4 {
				r = '€'
			}
			out.WriteRune(r)
		}
		return out.String(), nil
	}
	return "", errors.New("unknown charset")
}
