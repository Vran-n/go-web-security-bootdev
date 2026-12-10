package pawpal

import (
	"crypto/subtle"
	"fmt"
	"strings"
)

type WebhookOutcome string

const (
	WebhookUnauthorized WebhookOutcome = "unauthorized"
	WebhookMalformed    WebhookOutcome = "malformed"
	WebhookApproved     WebhookOutcome = "approved"
)

type WebhookVerification struct {
	Outcome WebhookOutcome
	OrderID int64
}

func CreateCheckoutURL(orderID int64) string {
	return fmt.Sprintf("https://pawpal.example/checkout?orderId=%d", orderID)
}

func VerifyWebhook(providedKey, expectedKey string, payload any) WebhookVerification {
	payloadRecord, _ := payload.(map[string]any)
	orderID, ok_orderID := payloadRecord["orderId"].(float64)
	status, ok_status := payloadRecord["status"].(string)
	if !ok_orderID || !ok_status {
		return WebhookVerification{Outcome: WebhookMalformed, OrderID: int64(orderID)}
	}
	if subtle.ConstantTimeCompare([]byte(providedKey), []byte(expectedKey)) == 0 {
		return WebhookVerification{Outcome: WebhookUnauthorized, OrderID: int64(orderID)}
	}
	if orderID < 0 || !(strings.Compare(status, "approved") == 0) {
		return WebhookVerification{Outcome: WebhookMalformed, OrderID: int64(orderID)}
	}
	return WebhookVerification{Outcome: WebhookApproved, OrderID: int64(orderID)}
}
