package inventory

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf16"

	"riskcontrol/internal/i18n"
)

func formatPlistParseWarning(lang string, err error) string {
	if !i18n.IsZh(lang) {
		return fmt.Sprintf("failed to parse Info.plist: %v", err)
	}
	if err == nil {
		return "解析 Info.plist 失败"
	}
	switch err.Error() {
	case "empty plist":
		return "解析 Info.plist 失败：文件内容为空"
	case "binary plist too short":
		return "解析 Info.plist 失败：二进制属性列表文件过短"
	default:
		return "解析 Info.plist 失败：文件格式无效或已损坏"
	}
}

// parseInfoPlistDict extracts top-level string key/value pairs from an XML or binary (bplist00) Info.plist.
func parseInfoPlistDict(data []byte) (map[string]string, error) {
	if len(data) == 0 {
		return nil, errors.New("empty plist")
	}
	if bytes.HasPrefix(data, []byte("bplist00")) {
		return parseBinaryPlistDict(data)
	}
	return parseXMLPlistDict(data)
}

func parseXMLPlistDict(data []byte) (map[string]string, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	result := make(map[string]string)

	depth := 0
	inTopDict := false
	var currentKey string
	expectValue := false

	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return result, err
		}

		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local == "dict" {
				depth++
				if depth == 1 {
					inTopDict = true
				}
				continue
			}
			if !inTopDict || depth != 1 {
				if t.Name.Local == "array" {
					depth++
				}
				continue
			}
			switch t.Name.Local {
			case "key":
				var keyText string
				if err := dec.DecodeElement(&keyText, &t); err != nil {
					return result, err
				}
				currentKey = strings.TrimSpace(keyText)
				expectValue = true
			case "string":
				if expectValue && currentKey != "" {
					var val string
					if err := dec.DecodeElement(&val, &t); err != nil {
						return result, err
					}
					result[currentKey] = strings.TrimSpace(val)
					expectValue = false
					currentKey = ""
				}
			case "true", "false", "integer", "real", "date", "data":
				if expectValue {
					_ = dec.Skip()
					expectValue = false
					currentKey = ""
				}
			case "array":
				depth++
				expectValue = false
				currentKey = ""
			}
		case xml.EndElement:
			if t.Name.Local == "dict" || t.Name.Local == "array" {
				if depth > 0 {
					depth--
				}
				if depth == 0 {
					inTopDict = false
				}
			}
		}
	}
	return result, nil
}

func parseBinaryPlistDict(data []byte) (map[string]string, error) {
	if len(data) < 40 {
		return nil, errors.New("binary plist too short")
	}
	trailer := data[len(data)-32:]
	offsetIntSize := int(trailer[6])
	objectRefSize := int(trailer[7])
	numObjects := binary.BigEndian.Uint64(trailer[8:16])
	topObject := binary.BigEndian.Uint64(trailer[16:24])
	offsetTableOffset := binary.BigEndian.Uint64(trailer[24:32])

	if !validIntSize(offsetIntSize) || !validIntSize(objectRefSize) {
		return nil, fmt.Errorf("invalid binary plist int sizes: %d/%d", offsetIntSize, objectRefSize)
	}
	if numObjects == 0 || topObject >= numObjects {
		return nil, errors.New("invalid binary plist object counts")
	}
	tableSize := numObjects * uint64(offsetIntSize)
	if offsetTableOffset < 8 || offsetTableOffset+tableSize > uint64(len(data)-32) {
		return nil, errors.New("invalid binary plist offset table bounds")
	}

	readInt := func(buf []byte) uint64 {
		var v uint64
		for _, b := range buf {
			v = (v << 8) | uint64(b)
		}
		return v
	}

	getOffset := func(objIdx uint64) (int, error) {
		if objIdx >= numObjects {
			return 0, errors.New("object index out of range")
		}
		pos := int(offsetTableOffset) + int(objIdx)*offsetIntSize
		off := readInt(data[pos : pos+offsetIntSize])
		if off < 8 || off >= offsetTableOffset {
			return 0, errors.New("object offset out of range")
		}
		return int(off), nil
	}

	readLength := func(pos int, info byte) (int, int, error) {
		if info != 0x0f {
			return int(info), pos, nil
		}
		if pos >= len(data)-32 {
			return 0, 0, errors.New("truncated extended length marker")
		}
		intMarker := data[pos]
		if intMarker>>4 != 0x1 {
			return 0, 0, errors.New("unexpected extended length marker")
		}
		byteCount := 1 << (intMarker & 0x0f)
		if byteCount > 8 || pos+1+byteCount > len(data)-32 {
			return 0, 0, errors.New("extended length out of bounds")
		}
		length := readInt(data[pos+1 : pos+1+byteCount])
		return int(length), pos + 1 + byteCount, nil
	}

	readString := func(objIdx uint64) (string, bool) {
		off, err := getOffset(objIdx)
		if err != nil {
			return "", false
		}
		marker := data[off]
		kind := marker >> 4
		info := marker & 0x0f
		switch kind {
		case 0x5: // ASCII string
			n, start, err := readLength(off+1, info)
			if err != nil || n < 0 || start+n > len(data)-32 {
				return "", false
			}
			return string(data[start : start+n]), true
		case 0x6: // UTF-16BE string
			n, start, err := readLength(off+1, info)
			if err != nil || n < 0 || start+n*2 > len(data)-32 {
				return "", false
			}
			units := make([]uint16, n)
			for i := 0; i < n; i++ {
				units[i] = binary.BigEndian.Uint16(data[start+i*2 : start+i*2+2])
			}
			return string(utf16.Decode(units)), true
		default:
			return "", false
		}
	}

	topOff, err := getOffset(topObject)
	if err != nil {
		return nil, err
	}
	marker := data[topOff]
	if marker>>4 != 0xD {
		return nil, errors.New("binary plist top object is not a dict")
	}
	count, refsStart, err := readLength(topOff+1, marker&0x0f)
	if err != nil || count < 0 {
		return nil, errors.New("invalid binary plist dict count")
	}
	totalRefsBytes := count * 2 * objectRefSize
	if refsStart+totalRefsBytes > len(data)-32 {
		return nil, errors.New("binary plist dict refs out of bounds")
	}

	result := make(map[string]string, count)
	for i := 0; i < count; i++ {
		kPos := refsStart + i*objectRefSize
		vPos := refsStart + (count+i)*objectRefSize
		kIdx := readInt(data[kPos : kPos+objectRefSize])
		vIdx := readInt(data[vPos : vPos+objectRefSize])
		if k, ok := readString(kIdx); ok {
			if v, ok := readString(vIdx); ok {
				result[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
	}
	return result, nil
}

func validIntSize(n int) bool {
	return n == 1 || n == 2 || n == 4 || n == 8
}
