package networkdiscovery

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	// active nmap processes (gauge)
	NmapProcesses = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: "mirasec",
		Name:      "nmap_processes_active",
		Help:      "Number of active nmap processes.",
	})

	// total nmap acquisitions (counter)
	NmapAcquires = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: "mirasec",
		Name:      "nmap_acquires_total",
		Help:      "Total number of nmap semaphore acquisitions.",
	})

	// chunk processing duration
	ChunkDurationSeconds = promauto.NewHistogram(prometheus.HistogramOpts{
		Namespace: "mirasec",
		Name:      "network_discovery_chunk_duration_seconds",
		Help:      "Duration in seconds to process a discovery subnet chunk.",
		Buckets:   prometheus.DefBuckets,
	})

	// discovered hosts counter
	HostsUpTotal = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: "mirasec",
		Name:      "network_discovery_hosts_up_total",
		Help:      "Total number of hosts discovered as up.",
	})

	// discovered open ports counter
	PortsFoundTotal = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: "mirasec",
		Name:      "network_discovery_ports_found_total",
		Help:      "Total number of open ports discovered during scans.",
	})

	// nmap errors
	NmapErrorsTotal = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: "mirasec",
		Name:      "nmap_errors_total",
		Help:      "Total number of nmap errors observed.",
	})
)
