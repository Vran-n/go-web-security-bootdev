package api

import (
	"net/http"
	"strings"

	"github.com/bootdotdev/learn-web-security/internal/accounts"
	"github.com/bootdotdev/learn-web-security/internal/auth/sessions"
	"github.com/bootdotdev/learn-web-security/internal/httpx"
	"github.com/bootdotdev/learn-web-security/internal/logging"
	"github.com/bootdotdev/learn-web-security/internal/orders"
	"github.com/bootdotdev/learn-web-security/internal/storefront"
)

type integrationOrderResponse struct {
	ID         int64  `json:"id"`
	Status     string `json:"status"`
	TotalCents int64  `json:"total_cents"`
	CreatedAt  string `json:"created_at"`
}

type orderItemResponse struct {
	ProductID   int64  `json:"product_id"`
	ProductName string `json:"product_name"`
	Quantity    int64  `json:"quantity"`
	PriceCents  int64  `json:"price_cents"`
}

type orderResponse struct {
	ID         int64  `json:"id"`
	Status     string `json:"status"`
	TotalCents int64  `json:"total_cents"`
	CreatedAt  string `json:"created_at"`
}

type productResponse struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	ImagePath   string `json:"image_path"`
	PriceCents  int64  `json:"price_cents"`
}

type Handler struct {
	accountStore      *accounts.Store
	orderStore        *orders.Store
	productStore      *storefront.Store
	apiStore          *Store
	logger            *logging.Logger
	maxProductResults int64
}

func NewHandler(accountStore *accounts.Store, orderStore *orders.Store, productStore *storefront.Store, apiStore *Store, logger *logging.Logger, maxProductResults int) *Handler {
	return &Handler{
		accountStore: accountStore, orderStore: orderStore, productStore: productStore, apiStore: apiStore,
		logger: logger, maxProductResults: int64(maxProductResults),
	}
}

func (handler *Handler) AccountOrders(responseWriter http.ResponseWriter, request *http.Request) {
	current, ok := handler.requireAuthentication(responseWriter, request)
	if !ok {
		return
	}
	orders, err := handler.orderStore.ListForUser(request.Context(), current.User.ID)
	if err != nil {
		handler.internalError(responseWriter, request, err)
		return
	}
	order_responses := make([]orderResponse, 0, len(orders))
	for _, order := range orders {
		order_responses = append(
			order_responses,
			toOrderResponse(order),
		)
	}
	httpx.RespondWithJSON(responseWriter, http.StatusOK, map[string]any{"orders": order_responses})
}

func (handler *Handler) Order(responseWriter http.ResponseWriter, request *http.Request) {
	session, ok := handler.requireAuthentication(responseWriter, request)
	if !ok {
		return
	}
	orderID, valid := httpx.ParseSafeInteger(request.PathValue("id"))
	if !valid {
		httpx.RespondWithJSON(responseWriter, http.StatusNotFound, map[string]string{"error": "Order not found"})
		return
	}
	order, found, err := handler.orderStore.FindByID(request.Context(), orderID)
	if err != nil {
		handler.internalError(responseWriter, request, err)
		return
	}
	if !found {
		httpx.RespondWithJSON(responseWriter, http.StatusNotFound, map[string]string{"error": "Order not found"})
		return
	}
	if order.UserID != session.Session.UserID {
		httpx.RespondWithJSON(responseWriter, http.StatusNotFound, map[string]string{"error": "Order not found"})
		return
	}
	order_response := toOrderResponse(order)

	items, err := handler.orderStore.ListItems(request.Context(), order.ID)
	if err != nil {
		handler.internalError(responseWriter, request, err)
		return
	}
	item_responses := make([]orderItemResponse, 0, len(items))
	for _, item := range items {
		item_responses = append(
			item_responses,
			toOrderItemResponse(item),
		)
	}
	httpx.RespondWithJSON(responseWriter, http.StatusOK, map[string]any{"order": order_response, "items": item_responses})
}

func (handler *Handler) Products(responseWriter http.ResponseWriter, request *http.Request) {
	products, err := handler.productStore.ListProducts(request.Context(), handler.maxProductResults)
	if err != nil {
		handler.internalError(responseWriter, request, err)
		return
	}
	product_responses := make([]productResponse, 0, len(products))
	for _, product := range products {
		product_responses = append(
			product_responses,
			toProductResponse(product),
		)
	}
	httpx.RespondWithJSON(responseWriter, http.StatusOK, map[string]any{"products": product_responses})
}

func (handler *Handler) WarehouseOrders(responseWriter http.ResponseWriter, request *http.Request) {
	rawkey := request.Header.Get("X-API-Key")
	if strings.Compare(rawkey, "") == 0 {
		httpx.RespondWithJSON(responseWriter, http.StatusUnauthorized, map[string]string{"error": "missing API key"})
		return
	}

	key, valid, err := handler.apiStore.FindKey(request.Context(), rawkey)
	if err != nil {
		httpx.RespondWithJSON(responseWriter, http.StatusUnauthorized, map[string]string{"error": err.Error()})
		return
	}
	if !valid {
		httpx.RespondWithJSON(responseWriter, http.StatusUnauthorized, map[string]string{"error": "invalid API key"})
		return
	}
	if strings.Compare(key.Scope, "orders:read") != 0 {
		httpx.RespondWithError(responseWriter, http.StatusForbidden, "API key is missing a scope")
		return
	}
	quota, err := handler.apiStore.ConsumeQuota(request.Context(), key.ID)
	if err != nil {
		handler.internalError(responseWriter, request, err)
		return
	}
	SetQuotaHeaders(responseWriter, quota)
	if !quota.Allowed {
		RespondWithQuotaExhausted(responseWriter, quota)
		return
	}

	orders, err := handler.orderStore.ListAll(request.Context())
	if err != nil {
		handler.internalError(responseWriter, request, err)
		return
	}
	responses := make([]integrationOrderResponse, 0, len(orders))
	for _, order := range orders {
		responses = append(responses, integrationOrderResponse{
			ID: order.ID, Status: order.Status, TotalCents: order.TotalCents, CreatedAt: order.CreatedAt,
		})
	}
	httpx.RespondWithJSON(responseWriter, http.StatusOK, map[string]any{
		"integration": "Warehouse Fulfillment Integration",
		"orders":      responses,
		"quota":       ToQuotaResponse(quota),
	})
}

func (handler *Handler) requireAuthentication(responseWriter http.ResponseWriter, request *http.Request) (accounts.CurrentSession, bool) {
	current, found, err := sessions.Current(request, handler.accountStore)
	if err != nil {
		handler.internalError(responseWriter, request, err)
		return accounts.CurrentSession{}, false
	}
	if !found {
		httpx.RespondWithJSON(responseWriter, http.StatusUnauthorized, map[string]string{"error": "Authentication required"})
		return accounts.CurrentSession{}, false
	}
	return current, true
}

func (handler *Handler) internalError(responseWriter http.ResponseWriter, request *http.Request, err error) {
	_ = handler.logger.Event("unhandled_error", map[string]any{"method": request.Method, "path": request.URL.Path, "message": err.Error()})
	httpx.RespondWithError(responseWriter, http.StatusInternalServerError, err.Error())
}

func toOrderItemResponse(item orders.Item) orderItemResponse {
	return orderItemResponse{
		ProductID:   item.ID,
		ProductName: item.ProductName,
		Quantity:    item.Quantity,
		PriceCents:  item.PriceCents,
	}
}

func toOrderResponse(order orders.Order) orderResponse {
	return orderResponse{
		ID:         order.ID,
		Status:     order.Status,
		TotalCents: order.TotalCents,
		CreatedAt:  order.CreatedAt,
	}
}

func toProductResponse(product storefront.Product) productResponse {
	return productResponse{
		ID:          product.ID,
		Name:        product.Name,
		Description: product.Description,
		ImagePath:   product.ImagePath,
		PriceCents:  product.PriceCents,
	}
}
