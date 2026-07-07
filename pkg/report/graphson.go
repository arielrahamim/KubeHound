package report

import (
	"encoding/json"
	"fmt"
)

// GraphSON v3 responses wrap every value as {"@type": ..., "@value": ...}. decode
// recursively collapses those wrappers into native Go values so the query layer can
// work with plain maps/slices/int64/string instead of the typed envelopes.
func decodeGSON(raw interface{}) interface{} {
	switch v := raw.(type) {
	case map[string]interface{}:
		t, typed := v["@type"].(string)
		val, hasVal := v["@value"]
		if typed && hasVal {
			return decodeTyped(t, val)
		}
		// Plain object (not a GraphSON envelope).
		out := make(map[string]interface{}, len(v))
		for k, e := range v {
			out[k] = decodeGSON(e)
		}

		return out
	case []interface{}:
		out := make([]interface{}, len(v))
		for i, e := range v {
			out[i] = decodeGSON(e)
		}

		return out
	default:
		return v
	}
}

func decodeTyped(t string, val interface{}) interface{} {
	switch t {
	case "g:Int64", "g:Int32", "g:Long":
		// json numbers decode as float64; keep integer precision as int64.
		if f, ok := val.(float64); ok {
			return int64(f)
		}

		return val
	case "g:Double", "g:Float":
		return val
	case "g:List", "g:Set":
		return decodeGSON(val)
	case "g:Map":
		// GraphSON maps are a flat [k1, v1, k2, v2, ...] array. Fold into a Go map
		// keyed by the string form of each key (all keys we query are strings).
		arr, ok := val.([]interface{})
		if !ok {
			return decodeGSON(val)
		}
		out := make(map[string]interface{}, len(arr)/2)
		for i := 0; i+1 < len(arr); i += 2 {
			key := fmt.Sprintf("%v", decodeGSON(arr[i]))
			out[key] = decodeGSON(arr[i+1])
		}

		return out
	case "g:Vertex":
		m, _ := decodeGSON(val).(map[string]interface{})

		return vertexFrom(m)
	case "g:Edge":
		m, _ := decodeGSON(val).(map[string]interface{})

		return edgeFrom(m)
	case "g:Path":
		m, _ := decodeGSON(val).(map[string]interface{})
		objs, _ := m["objects"].([]interface{})

		return gsonPath{objects: objs}
	default:
		// Unknown scalar wrapper (e.g. g:UUID) — return the inner value as-is.

		return decodeGSON(val)
	}
}

type gsonVertex struct {
	ID    int64
	Label string
}

type gsonEdge struct {
	Label     string
	InV       int64
	OutV      int64
	InVLabel  string
	OutVLabel string
}

type gsonPath struct {
	objects []interface{}
}

func vertexFrom(m map[string]interface{}) gsonVertex {
	return gsonVertex{ID: asInt64(m["id"]), Label: asString(m["label"])}
}

func edgeFrom(m map[string]interface{}) gsonEdge {
	return gsonEdge{
		Label:     asString(m["label"]),
		InV:       asInt64(m["inV"]),
		OutV:      asInt64(m["outV"]),
		InVLabel:  asString(m["inVLabel"]),
		OutVLabel: asString(m["outVLabel"]),
	}
}

func asInt64(v interface{}) int64 {
	switch n := v.(type) {
	case int64:
		return n
	case float64:
		return int64(n)
	}

	return 0
}

func asString(v interface{}) string {
	if s, ok := v.(string); ok {
		return s
	}
	if v == nil {
		return ""
	}

	return fmt.Sprintf("%v", v)
}

// unmarshalResult parses a raw Gremlin HTTP response body and returns the decoded
// result.data list (one element per row).
func unmarshalResult(body []byte) ([]interface{}, error) {
	var envelope struct {
		Result struct {
			Data json.RawMessage `json:"data"`
		} `json:"result"`
		Status struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"status"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, fmt.Errorf("decode gremlin response: %w", err)
	}
	if envelope.Status.Code != 0 && envelope.Status.Code != 200 {
		return nil, fmt.Errorf("gremlin error %d: %s", envelope.Status.Code, envelope.Status.Message)
	}

	var data interface{}
	if err := json.Unmarshal(envelope.Result.Data, &data); err != nil {
		return nil, fmt.Errorf("decode result data: %w", err)
	}
	decoded := decodeGSON(data)
	list, ok := decoded.([]interface{})
	if !ok {
		if decoded == nil {
			return nil, nil
		}

		return []interface{}{decoded}, nil
	}

	return list, nil
}
