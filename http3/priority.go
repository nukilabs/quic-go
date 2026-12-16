package http3

import "strings"

const defaultPriorityUrgency int8 = 3

// parsePriority parses the RFC 9218 Priority header field value. It only
// recognizes the u and i parameters; malformed members return both defaults.
func parsePriority(value string) (urgency int8, incremental bool) {
	urgency = defaultPriorityUrgency

	var inString, escapes bool
	for i, start := 0, 0; i <= len(value); i++ {
		switch {
		case i == len(value) || !inString && value[i] == ',':
			member, _, _ := strings.Cut(strings.TrimSpace(value[start:i]), ";")
			start = i + 1
			key, item, hasValue := strings.Cut(member, "=")
			if key == "" || hasValue && item == "" {
				return defaultPriorityUrgency, false
			}
			switch key {
			case "u":
				if hasValue && len(item) == 1 && item[0] >= '0' && item[0] <= '7' {
					urgency = int8(item[0] - '0')
				}
			case "i":
				if !hasValue || item == "?1" {
					incremental = true
				} else if item == "?0" {
					incremental = false
				}
			}
		case escapes && value[i] == '\\':
			i++
		case value[i] == '"':
			inString = !inString
			escapes = inString && (i == 0 || value[i-1] != '%')
		}
	}
	if inString {
		return defaultPriorityUrgency, false
	}
	return urgency, incremental
}

// PriorityUpdates selects if and how a client sends PRIORITY_UPDATE frames (RFC 9218, Section 7).
// A frame is sent for every request whose Priority header field differs from the default priority.
// With [PriorityUpdatesQuiche], a request without that header field gets one according to its Priority.
// It is sent in the same packet as the request.
type PriorityUpdates uint8

const (
	// PriorityUpdatesNone sends no PRIORITY_UPDATE frames.
	PriorityUpdatesNone PriorityUpdates = iota
	// PriorityUpdatesQuiche sends them the way Chromium does:
	// ahead of the request, with a priority like "u=0, i".
	PriorityUpdatesQuiche
	// PriorityUpdatesNeqo sends them the way Firefox does:
	// after the header section of the request, with a priority like "u=0,i".
	PriorityUpdatesNeqo
)

// priorityFieldValue serializes a priority for a PRIORITY_UPDATE frame.
// Parameters that have their default value are omitted.
// Chromium separates the parameters by a comma and a space, Firefox by a comma.
func priorityFieldValue(urgency int8, incremental bool, separator string) string {
	var value string
	if urgency != defaultPriorityUrgency {
		value = "u=" + string(rune('0'+urgency))
	}
	if incremental {
		if value != "" {
			value += separator
		}
		value += "i"
	}
	return value
}
