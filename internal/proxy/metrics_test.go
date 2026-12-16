package proxy

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

// TestNoTrafficSizeMetric checks that this package registers no byte count of
// the traffic. A byte count anyone on the metrics listener can read measures
// the size of other people's requests and responses. A labelled counter shows
// in a scrape only once it has counted, so the test registers the name itself:
// that fails while the package holds it.
func TestNoTrafficSizeMetric(t *testing.T) {
	probe := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "gateway_bytes_total", Help: "probe"}, []string{"direction"})
	if err := prometheus.DefaultRegisterer.Register(probe); err != nil {
		t.Fatalf("gateway_bytes_total is registered: %v", err)
	}
	prometheus.DefaultRegisterer.Unregister(probe)
}
