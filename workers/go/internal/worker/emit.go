package worker

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
)

const emitWriterBufferSize = 256 * 1024

type eventEmitter struct {
	buffered *bufio.Writer
	encoder  *json.Encoder
	scanID   string
	seq      uint64
}

// Typed event envelopes keep JSON tags in strict alphabetical order so the
// emitted NDJSON matches the historical map[string]any byte layout without
// map allocations or reflection key sorting per line.
type scanStartedEvent struct {
	Adapter             string   `json:"adapter"`
	AdapterVersion      string   `json:"adapter_version"`
	Event               string   `json:"event"`
	ProfileIDs          []string `json:"profile_ids"`
	ProjectCodeExecuted bool     `json:"project_code_executed"`
	ProtocolVersion     string   `json:"protocol_version"`
	Root                string   `json:"root"`
	SafeMode            bool     `json:"safe_mode"`
	ScanID              string   `json:"scan_id"`
	Seq                 uint64   `json:"seq"`
}

type profileDeclaredEvent struct {
	Adapter         string  `json:"adapter"`
	AdapterVersion  string  `json:"adapter_version"`
	Event           string  `json:"event"`
	Profile         Profile `json:"profile"`
	ProtocolVersion string  `json:"protocol_version"`
	ScanID          string  `json:"scan_id"`
	Seq             uint64  `json:"seq"`
}

type nodeUpsertEvent struct {
	Adapter         string `json:"adapter"`
	AdapterVersion  string `json:"adapter_version"`
	Event           string `json:"event"`
	Node            Node   `json:"node"`
	ProtocolVersion string `json:"protocol_version"`
	ScanID          string `json:"scan_id"`
	Seq             uint64 `json:"seq"`
}

type dependencySiteEvent struct {
	Adapter         string `json:"adapter"`
	AdapterVersion  string `json:"adapter_version"`
	Event           string `json:"event"`
	ProtocolVersion string `json:"protocol_version"`
	ScanID          string `json:"scan_id"`
	Seq             uint64 `json:"seq"`
	Site            Site   `json:"site"`
}

type edgeUpsertEvent struct {
	Adapter         string `json:"adapter"`
	AdapterVersion  string `json:"adapter_version"`
	Edge            Edge   `json:"edge"`
	Event           string `json:"event"`
	ProtocolVersion string `json:"protocol_version"`
	ScanID          string `json:"scan_id"`
	Seq             uint64 `json:"seq"`
}

type diagnosticEvent struct {
	Adapter         string     `json:"adapter"`
	AdapterVersion  string     `json:"adapter_version"`
	Diagnostic      Diagnostic `json:"diagnostic"`
	Event           string     `json:"event"`
	ProtocolVersion string     `json:"protocol_version"`
	ScanID          string     `json:"scan_id"`
	Seq             uint64     `json:"seq"`
}

type fileCompletedEvent struct {
	Adapter         string `json:"adapter"`
	AdapterVersion  string `json:"adapter_version"`
	DiscoveredSites int    `json:"discovered_sites"`
	EmittedSites    int    `json:"emitted_sites"`
	Event           string `json:"event"`
	Path            string `json:"path"`
	ProtocolVersion string `json:"protocol_version"`
	Reason          string `json:"reason,omitempty"`
	ScanID          string `json:"scan_id"`
	Seq             uint64 `json:"seq"`
	Skipped         bool   `json:"skipped"`
	SkippedSites    int    `json:"skipped_sites"`
}

type profileCompletedEvent struct {
	Adapter         string   `json:"adapter"`
	AdapterVersion  string   `json:"adapter_version"`
	Coverage        Coverage `json:"coverage"`
	Event           string   `json:"event"`
	ProfileID       string   `json:"profile_id"`
	ProtocolVersion string   `json:"protocol_version"`
	ScanID          string   `json:"scan_id"`
	Seq             uint64   `json:"seq"`
}

type scanCompletedEvent struct {
	Adapter         string   `json:"adapter"`
	AdapterVersion  string   `json:"adapter_version"`
	Coverage        Coverage `json:"coverage"`
	Event           string   `json:"event"`
	ProtocolVersion string   `json:"protocol_version"`
	ScanID          string   `json:"scan_id"`
	Seq             uint64   `json:"seq"`
}

func Emit(writer io.Writer, scanID string, result Result) error {
	emitter := newEventEmitter(writer, scanID)
	emitter.seq++
	if err := emitter.encode("scan_started", scanStartedEvent{
		Adapter:             AdapterName,
		AdapterVersion:      AdapterVersion,
		Event:               "scan_started",
		ProfileIDs:          []string{result.Profile.ID},
		ProjectCodeExecuted: false,
		ProtocolVersion:     ProtocolVersion,
		Root:                result.Root,
		SafeMode:            true,
		ScanID:              emitter.scanID,
		Seq:                 emitter.seq,
	}); err != nil {
		return err
	}
	emitter.seq++
	if err := emitter.encode("profile_declared", profileDeclaredEvent{
		Adapter:         AdapterName,
		AdapterVersion:  AdapterVersion,
		Event:           "profile_declared",
		Profile:         result.Profile,
		ProtocolVersion: ProtocolVersion,
		ScanID:          emitter.scanID,
		Seq:             emitter.seq,
	}); err != nil {
		return err
	}
	nodeRecord := nodeUpsertEvent{
		Adapter:         AdapterName,
		AdapterVersion:  AdapterVersion,
		Event:           "node_upsert",
		ProtocolVersion: ProtocolVersion,
		ScanID:          emitter.scanID,
	}
	for _, node := range result.Nodes {
		emitter.seq++
		nodeRecord.Seq = emitter.seq
		nodeRecord.Node = node
		if err := emitter.encode("node_upsert", &nodeRecord); err != nil {
			return err
		}
	}
	siteRecord := dependencySiteEvent{
		Adapter:         AdapterName,
		AdapterVersion:  AdapterVersion,
		Event:           "dependency_site",
		ProtocolVersion: ProtocolVersion,
		ScanID:          emitter.scanID,
	}
	for _, site := range result.Sites {
		emitter.seq++
		siteRecord.Seq = emitter.seq
		siteRecord.Site = site
		if err := emitter.encode("dependency_site", &siteRecord); err != nil {
			return err
		}
	}
	edgeRecord := edgeUpsertEvent{
		Adapter:         AdapterName,
		AdapterVersion:  AdapterVersion,
		Event:           "edge_upsert",
		ProtocolVersion: ProtocolVersion,
		ScanID:          emitter.scanID,
	}
	for _, edge := range result.Edges {
		emitter.seq++
		edgeRecord.Seq = emitter.seq
		edgeRecord.Edge = edge
		if err := emitter.encode("edge_upsert", &edgeRecord); err != nil {
			return err
		}
	}
	diagRecord := diagnosticEvent{
		Adapter:         AdapterName,
		AdapterVersion:  AdapterVersion,
		Event:           "diagnostic",
		ProtocolVersion: ProtocolVersion,
		ScanID:          emitter.scanID,
	}
	for _, diagnostic := range result.Diagnostics {
		emitter.seq++
		diagRecord.Seq = emitter.seq
		diagRecord.Diagnostic = diagnostic
		if err := emitter.encode("diagnostic", &diagRecord); err != nil {
			return err
		}
	}
	fileRecord := fileCompletedEvent{
		Adapter:         AdapterName,
		AdapterVersion:  AdapterVersion,
		Event:           "file_completed",
		ProtocolVersion: ProtocolVersion,
		ScanID:          emitter.scanID,
	}
	for _, file := range result.Files {
		emitter.seq++
		fileRecord.Seq = emitter.seq
		fileRecord.Path = file.Path
		fileRecord.DiscoveredSites = file.DiscoveredSites
		fileRecord.EmittedSites = file.EmittedSites
		fileRecord.SkippedSites = file.SkippedSites
		fileRecord.Skipped = file.Skipped
		fileRecord.Reason = file.Reason
		if err := emitter.encode("file_completed", &fileRecord); err != nil {
			return err
		}
	}
	emitter.seq++
	if err := emitter.encode("profile_completed", profileCompletedEvent{
		Adapter:         AdapterName,
		AdapterVersion:  AdapterVersion,
		Coverage:        result.Coverage,
		Event:           "profile_completed",
		ProfileID:       result.Profile.ID,
		ProtocolVersion: ProtocolVersion,
		ScanID:          emitter.scanID,
		Seq:             emitter.seq,
	}); err != nil {
		return err
	}
	emitter.seq++
	if err := emitter.encode("scan_completed", scanCompletedEvent{
		Adapter:         AdapterName,
		AdapterVersion:  AdapterVersion,
		Coverage:        result.Coverage,
		Event:           "scan_completed",
		ProtocolVersion: ProtocolVersion,
		ScanID:          emitter.scanID,
		Seq:             emitter.seq,
	}); err != nil {
		return err
	}
	return emitter.flush()
}

func EmitFailure(writer io.Writer, scanID, root string, scanErr error) error {
	emitter := newEventEmitter(writer, scanID)
	emitter.seq++
	if err := emitter.encode("scan_started", scanStartedEvent{
		Adapter:             AdapterName,
		AdapterVersion:      AdapterVersion,
		Event:               "scan_started",
		ProfileIDs:          []string{},
		ProjectCodeExecuted: false,
		ProtocolVersion:     ProtocolVersion,
		Root:                root,
		SafeMode:            true,
		ScanID:              emitter.scanID,
		Seq:                 emitter.seq,
	}); err != nil {
		return err
	}
	diagnostic := Diagnostic{
		ID: stableID("diagnostic", "scan-failure", root, scanErr.Error()), Code: "scan_failure",
		Severity: "error", Message: scanErr.Error(), Recoverable: false,
	}
	emitter.seq++
	if err := emitter.encode("diagnostic", diagnosticEvent{
		Adapter:         AdapterName,
		AdapterVersion:  AdapterVersion,
		Diagnostic:      diagnostic,
		Event:           "diagnostic",
		ProtocolVersion: ProtocolVersion,
		ScanID:          emitter.scanID,
		Seq:             emitter.seq,
	}); err != nil {
		return err
	}
	coverage := Coverage{ProjectCodeExecuted: false, Completeness: []string{}, Reasons: []string{"scan-failure"}}
	emitter.seq++
	if err := emitter.encode("scan_completed", scanCompletedEvent{
		Adapter:         AdapterName,
		AdapterVersion:  AdapterVersion,
		Coverage:        coverage,
		Event:           "scan_completed",
		ProtocolVersion: ProtocolVersion,
		ScanID:          emitter.scanID,
		Seq:             emitter.seq,
	}); err != nil {
		return err
	}
	return emitter.flush()
}

func newEventEmitter(writer io.Writer, scanID string) *eventEmitter {
	buffered := bufio.NewWriterSize(writer, emitWriterBufferSize)
	encoder := json.NewEncoder(buffered)
	encoder.SetEscapeHTML(false)
	return &eventEmitter{buffered: buffered, encoder: encoder, scanID: scanID}
}

func (e *eventEmitter) encode(event string, record any) error {
	if err := e.encoder.Encode(record); err != nil {
		return fmt.Errorf("encode %s event: %w", event, err)
	}
	return nil
}

func (e *eventEmitter) flush() error {
	if err := e.buffered.Flush(); err != nil {
		return fmt.Errorf("flush event stream: %w", err)
	}
	return nil
}
