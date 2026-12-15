package util

import (
	"crypto/tls"
	"net"
	"strconv"
	"strings"

	"gopkg.in/gomail.v2"
)

func SendEmail(host string, username string, password string, to string, subject string, body string) error {
	m := gomail.NewMessage()
	m.SetHeader("From", username)
	m.SetHeader("To", to)
	m.SetHeader("Subject", subject)
	m.SetBody("text/plain", body)

	serverHost := strings.TrimSpace(host)
	port := 465
	if h, p, err := net.SplitHostPort(serverHost); err == nil {
		if parsedPort, convErr := strconv.Atoi(p); convErr == nil && parsedPort > 0 {
			serverHost = h
			port = parsedPort
		}
	}

	d := gomail.NewDialer(serverHost, port, username, password)
	if port == 465 {
		d.SSL = true
	}
	d.TLSConfig = &tls.Config{
		ServerName: serverHost,
		MinVersion: tls.VersionTLS12,
	}

	// 发送邮件
	if err := d.DialAndSend(m); err != nil {
		return err
	}
	return nil
}
