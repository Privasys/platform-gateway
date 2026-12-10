package proxy

import (
	"github.com/Privasys/platform-gateway/internal/sni"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// keyExchangeOffers counts, for every connection to a host the gateway
// routes, whether the client offered the hybrid post-quantum key exchange.
// It is read from the ClientHello, so it covers spliced connections too,
// where the gateway never sees what the enclave negotiated. The labels take
// fixed values only.
var keyExchangeOffers = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateway_client_key_exchange_offers_total",
	Help: "Connections to routed hosts, by whether the client offered X25519MLKEM768 (offer: hybrid or classical) and by client kind (ratls: announces privasys-ratls/1; other: browsers and everything else)",
}, []string{"offer", "client"})

func countOffer(hello []byte, ratls bool) {
	offer, client := "classical", "other"
	if sni.OffersGroup(hello, sni.X25519MLKEM768) {
		offer = "hybrid"
	}
	if ratls {
		client = "ratls"
	}
	keyExchangeOffers.WithLabelValues(offer, client).Inc()
}
