package mailer

import (
	"bytes"
	"crypto/tls"
	"embed"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"text/template"
	"time"
)

//go:embed templates/*.tmpl
var templates embed.FS

type Mailer struct {
	Host                       string
	Port                       int
	Username, Password, Sender string
}

// Send renders an embedded template and sends it over SMTP. Credentials are
// passed to PlainAuth, which refuses to send them over an insecure remote link.
func (m Mailer) Send(recipient, name string, data any) error {
	if _, err := mail.ParseAddress(recipient); err != nil {
		return err
	}
	sender, err := mail.ParseAddress(m.Sender)
	if err != nil {
		return err
	}
	tmpl, err := template.ParseFS(templates, "templates/"+name+".tmpl")
	if err != nil {
		return err
	}
	var subject, body bytes.Buffer
	if err := tmpl.ExecuteTemplate(&subject, "subject", data); err != nil {
		return err
	}
	if err := tmpl.ExecuteTemplate(&body, "body", data); err != nil {
		return err
	}
	if strings.ContainsAny(subject.String(), "\r\n") {
		return fmt.Errorf("invalid email subject")
	}
	message := []byte(fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s", m.Sender, recipient, subject.String(), body.String()))
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(m.Host, fmt.Sprint(m.Port)), 10*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		return err
	}
	client, err := smtp.NewClient(conn, m.Host)
	if err != nil {
		return err
	}
	defer client.Close()
	if ok, _ := client.Extension("STARTTLS"); ok {
		if err := client.StartTLS(&tls.Config{ServerName: m.Host, MinVersion: tls.VersionTLS12}); err != nil {
			return err
		}
	} else if ip := net.ParseIP(m.Host); m.Host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return fmt.Errorf("SMTP server does not support STARTTLS")
	}
	if m.Username != "" {
		if err := client.Auth(smtp.PlainAuth("", m.Username, m.Password, m.Host)); err != nil {
			return err
		}
	}
	if err := client.Mail(sender.Address); err != nil {
		return err
	}
	if err := client.Rcpt(recipient); err != nil {
		return err
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(message); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return client.Quit()
}
