package fyersgosdk

import (
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/gorilla/websocket"
)

// binaryStrategy speaks the HSM binary protocol: length-prefixed binary
// frames, topic ids for feeds, and symbols converted to HSM tokens.
type binaryStrategy struct {
	f *FyersDataSocket
}

// Binary request types.
const (
	binaryReqAuth        = 1
	binaryReqSubscribe   = 4
	binaryReqUnsubscribe = 5
	binaryReqMode        = 12
)

// Binary channel modes.
const (
	binaryModeLite = 76
	binaryModeFull = 70
)

// binaryNullValue marks an absent field in a binary feed.
const binaryNullValue = -2147483648

// Big-endian append helpers (binary.BigEndian.Append* needs Go 1.19).
func appendUint16(b []byte, v uint16) []byte {
	return append(b, byte(v>>8), byte(v))
}

func appendUint32(b []byte, v uint32) []byte {
	return append(b, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

func appendUint64(b []byte, v uint64) []byte {
	return appendUint32(appendUint32(b, uint32(v>>32)), uint32(v))
}

func (b *binaryStrategy) sendOpcode() int {
	return websocket.BinaryMessage
}

// convertSymbols maps user symbols to HSM tokens through the symbol-token API.
// If the API fails it falls back to the last good result for the same
// request, so a reconnect can resubscribe during an API outage.
func (b *binaryStrategy) convertSymbols(symbols []string, dataType string) map[string]string {
	f := b.f
	cacheKey := dataType + "|" + strings.Join(symbols, ",")

	sc := newSymbolConversion(f.accessToken, dataType, f.logPath)
	dataDict, wrongSymbols, dpIndexFlag, errorMsg := sc.symbolToHSMToken(symbols)

	if errorMsg != "" || dataDict == nil {
		f.mu.Lock()
		cached := f.symbolCache[cacheKey]
		f.mu.Unlock()
		if cached != nil {
			return cached
		}
		f.emitError(DataError{"error": errorMsg})
		return nil
	}

	f.mu.Lock()
	f.symbolCache[cacheKey] = dataDict
	f.mu.Unlock()

	if len(wrongSymbols) > 0 {
		f.emitError(DataError{"invalid_symbols": wrongSymbols})
	}
	if dpIndexFlag {
		f.emitError(DataError{"error": INDEX_DEPTH_ERROR_MESSAGE})
	}
	return dataDict
}

func (b *binaryStrategy) accessTokenMsg() []byte {
	f := b.f
	bufferSize := 18 + len(f.hsmToken) + len(f.source)

	buffer := make([]byte, 0, bufferSize)
	buffer = appendUint16(buffer, uint16(bufferSize-2))
	buffer = append(buffer, binaryReqAuth)
	buffer = append(buffer, 4) // field count

	buffer = append(buffer, 1)
	buffer = appendUint16(buffer, uint16(len(f.hsmToken)))
	buffer = append(buffer, f.hsmToken...)

	buffer = append(buffer, 2)
	buffer = append(buffer, 0, 1)
	buffer = append(buffer, '1')

	buffer = append(buffer, 3)
	buffer = append(buffer, 0, 1)
	buffer = append(buffer, 1)

	buffer = append(buffer, 4)
	buffer = appendUint16(buffer, uint16(len(f.source)))
	buffer = append(buffer, f.source...)

	return buffer
}

func (b *binaryStrategy) modeMsg(lite bool) []byte {
	mode := byte(binaryModeFull)
	if lite {
		mode = binaryModeLite
	}

	buffer := make([]byte, 0, 20)
	buffer = append(buffer, 0, 0) // length, set below
	buffer = append(buffer, binaryReqMode)
	buffer = append(buffer, 2) // field count

	buffer = append(buffer, 1)
	buffer = append(buffer, 0, 8)
	buffer = appendUint64(buffer, uint64(1)<<b.f.channelNum)

	buffer = append(buffer, 2)
	buffer = append(buffer, 0, 1)
	buffer = append(buffer, mode)

	binary.BigEndian.PutUint16(buffer[:2], uint16(len(buffer)-2))
	return buffer
}

func (b *binaryStrategy) subscriptionMsg(keys []string, _ string) []byte {
	return b.scripsMsg(binaryReqSubscribe, keys)
}

func (b *binaryStrategy) unsubscriptionMsg(keys []string, _ string) []byte {
	return b.scripsMsg(binaryReqUnsubscribe, keys)
}

// scripsMsg builds a subscribe or unsubscribe frame for HSM tokens.
func (b *binaryStrategy) scripsMsg(reqType byte, keys []string) []byte {
	f := b.f

	symbolsData := make([]byte, 0, 2+len(keys)*24)
	symbolsData = appendUint16(symbolsData, uint16(len(keys)))
	for _, hsmSymbol := range keys {
		symbolsData = append(symbolsData, byte(len(hsmSymbol)))
		symbolsData = append(symbolsData, hsmSymbol...)
	}

	dataLen := 18 + len(symbolsData) + len(f.accessToken) + len(f.source)

	buffer := make([]byte, 0, 9+len(symbolsData))
	buffer = appendUint16(buffer, uint16(dataLen))
	buffer = append(buffer, reqType)
	buffer = append(buffer, 2) // field count

	buffer = append(buffer, 1)
	buffer = appendUint16(buffer, uint16(len(symbolsData)))
	buffer = append(buffer, symbolsData...)

	buffer = append(buffer, 2)
	buffer = append(buffer, 0, 1)
	buffer = append(buffer, byte(f.channelNum))

	return buffer
}

func (b *binaryStrategy) acknowledgementMsg(messageNumber uint32) []byte {
	buffer := make([]byte, 0, 7)
	buffer = append(buffer, 0, 0) // length, set below
	buffer = append(buffer, 6)
	buffer = appendUint32(buffer, messageNumber)
	binary.BigEndian.PutUint16(buffer[:2], uint16(len(buffer)-2))
	return buffer
}

// ---- response parsing ----

func (b *binaryStrategy) responseMsg(message []byte) {
	if len(message) < 3 {
		b.f.emitError(DataError{"error": "Message too short"})
		return
	}

	switch respType := message[2]; respType {
	case 1:
		b.handleAuthResponse(message)
	case 4:
		b.handleSubscribeResponse(message)
	case 5:
		b.handleUnsubscribeResponse(message)
	case 6:
		b.handleDataFeedResponse(message)
	case 7, 8:
		b.handleResumePauseResponse(message, int(respType))
	case 12:
		b.handleLiteFullModeResponse(message)
	case CUSTOM_MSG_RESP_TYPE:
		b.handleCustomMessage(message)
	}
}

// refTypeToType maps a custom message's refType (the wire response type of the
// related request) to the SDK's "type" string. Unmapped values fall back to
// CUSTOM_MSG_TYPE.
var refTypeToType = map[byte]string{
	1: AUTH_TYPE,
	4: SUBS_TYPE,
	5: UNSUBS_TYPE,
	7: CH_PAUSE_TYPE,
	8: CH_RESUME_TYPE,
}

// customMessage is a decoded HSM custom message frame (response type 51).
type customMessage struct {
	Code    int32
	Message string
	RefType byte
}

// parseCustomMessage decodes an HSM custom message frame (response type 51).
//
// Layout: [packetLen:2][respType:1][fieldCount:1] then, per field,
// [fieldID:1][fieldLen:2][value:fieldLen]. Field 1 is the code (int32),
// field 2 the message (UTF-8) and field 3 the refType. Unknown field ids are
// skipped for forward compatibility.
func parseCustomMessage(data []byte) (customMessage, error) {
	var out customMessage
	if len(data) < 4 || data[2] != CUSTOM_MSG_RESP_TYPE {
		return out, fmt.Errorf("not a custom message frame")
	}
	end := 2 + int(binary.BigEndian.Uint16(data[0:2]))
	if end > len(data) {
		return out, fmt.Errorf("truncated frame")
	}
	offset := 4
	for i := 0; i < int(data[3]); i++ {
		if offset+3 > end {
			return out, fmt.Errorf("truncated field header")
		}
		fieldID := data[offset]
		fieldLength := int(binary.BigEndian.Uint16(data[offset+1 : offset+3]))
		offset += 3
		if offset+fieldLength > end {
			return out, fmt.Errorf("truncated field value")
		}
		value := data[offset : offset+fieldLength]
		offset += fieldLength

		switch {
		case fieldID == 1 && fieldLength == 4:
			out.Code = int32(binary.BigEndian.Uint32(value))
		case fieldID == 2:
			out.Message = string(value)
		case fieldID == 3 && fieldLength == 1:
			out.RefType = value[0]
		}
	}
	return out, nil
}

// handleCustomMessage decodes a custom message (response type 51) and delivers
// it to OnError, preserving the server-provided code and message. A malformed
// frame is dropped, consistent with the other response handlers.
func (b *binaryStrategy) handleCustomMessage(data []byte) {
	msg, err := parseCustomMessage(data)
	if err != nil {
		return
	}

	msgType, ok := refTypeToType[msg.RefType]
	if !ok {
		msgType = CUSTOM_MSG_TYPE
	}

	b.f.emitError(DataError{
		"type":    msgType,
		"code":    int(msg.Code),
		"message": msg.Message,
		"s":       ERROR,
	})
}

func (b *binaryStrategy) handleAuthResponse(data []byte) {
	f := b.f
	if len(data) < 4 {
		return
	}

	offset := 4
	if offset+1 >= len(data) {
		return
	}
	offset += 1

	if offset+2 >= len(data) {
		return
	}
	fieldLength := binary.BigEndian.Uint16(data[offset : offset+2])
	offset += 2

	if offset+int(fieldLength) > len(data) {
		return
	}
	stringVal := string(data[offset : offset+int(fieldLength)])
	offset += int(fieldLength)

	if stringVal == "K" {
		f.emitMessage(DataResponse{
			"type":    AUTH_TYPE,
			"code":    SUCCESS_CODE,
			"message": AUTH_SUCCESS,
			"s":       SUCCESS,
		})
	} else {
		f.emitError(DataError{
			"type":    AUTH_TYPE,
			"code":    AUTH_ERROR_CODE,
			"message": AUTH_FAIL,
			"s":       ERROR,
		})
	}

	if offset+1+2+4 <= len(data) {
		offset += 1
		offset += 2
		f.ackCount = int(binary.BigEndian.Uint32(data[offset : offset+4]))
	}
}

// statusField returns the status string of a (un)subscribe response.
func statusField(data []byte) (string, bool) {
	offset := 5
	if offset+2 >= len(data) {
		return "", false
	}
	fieldLength := int(binary.BigEndian.Uint16(data[offset : offset+2]))
	offset += 2
	if offset+fieldLength > len(data) {
		return "", false
	}
	return string(data[offset : offset+fieldLength]), true
}

func (b *binaryStrategy) handleSubscribeResponse(data []byte) {
	stringVal, ok := statusField(data)
	if !ok {
		return
	}
	if stringVal == "K" {
		b.f.emitMessage(DataResponse{
			"type":    SUBS_TYPE,
			"code":    SUCCESS_CODE,
			"message": SUBSCRIBE_SUCCESS,
			"s":       SUCCESS,
		})
	} else {
		b.f.emitError(DataError{
			"type":    SUBS_TYPE,
			"code":    SUBS_ERROR_CODE,
			"message": SUBSCRIBE_FAIL,
			"s":       ERROR,
		})
	}
}

func (b *binaryStrategy) handleUnsubscribeResponse(data []byte) {
	stringVal, ok := statusField(data)
	if !ok {
		return
	}
	if stringVal == "K" {
		b.f.emitMessage(DataResponse{
			"type":    UNSUBS_TYPE,
			"code":    SUCCESS_CODE,
			"message": UNSUBSCRIBE_SUCCESS,
			"s":       SUCCESS,
		})
	} else {
		b.f.emitError(DataError{
			"type":    UNSUBS_TYPE,
			"code":    UNSUBS_ERROR_CODE,
			"message": UNSUBSCRIBE_FAIL,
			"s":       ERROR,
		})
	}
}

func (b *binaryStrategy) handleResumePauseResponse(data []byte, respType int) {
	messageType := "resume"
	if respType == 7 {
		messageType = "pause"
	}
	b.f.emitMessage(DataResponse{
		"type": messageType,
		"data": data,
	})
}

func (b *binaryStrategy) handleLiteFullModeResponse(data []byte) {
	f := b.f
	if len(data) < 4 {
		return
	}

	offset := 3
	if offset+1 >= len(data) {
		return
	}
	fieldCount := data[offset]
	offset += 1

	if fieldCount < 1 || offset+1+2 >= len(data) {
		return
	}
	offset += 1
	fieldLength := int(binary.BigEndian.Uint16(data[offset : offset+2]))
	offset += 2
	if offset+fieldLength > len(data) {
		return
	}

	if string(data[offset:offset+fieldLength]) != "K" {
		f.emitError(DataError{
			"code":    MODE_ERROR_CODE,
			"message": MODE_CHANGE_ERROR,
			"s":       ERROR,
		})
		return
	}

	messageType, message := FULL_MODE_TYPE, FULL_MODE
	if f.lite {
		messageType, message = LITE_MODE_TYPE, LITE_MODE
	}
	f.emitMessage(DataResponse{
		"type":    messageType,
		"code":    SUCCESS_CODE,
		"message": message,
		"s":       SUCCESS,
	})
}

func (b *binaryStrategy) handleDataFeedResponse(data []byte) {
	f := b.f
	fieldMappings := f.fieldMappings
	if fieldMappings == nil {
		f.emitError(DataError{"error": "Field mappings not loaded"})
		return
	}

	if len(data) < 9 {
		return
	}

	if f.ackCount > 0 {
		f.updateCount++
		messageNum := binary.BigEndian.Uint32(data[3:7])
		if f.updateCount == f.ackCount {
			f.messageQueue <- b.acknowledgementMsg(messageNum)
			f.updateCount = 0
		}
	}

	scripCount := binary.BigEndian.Uint16(data[7:9])
	offset := 9

	for i := 0; i < int(scripCount); i++ {
		if offset >= len(data) {
			break
		}

		dataType := data[offset]
		offset++

		switch dataType {
		case 83: // snapshot
			offset = b.handleSnapshotData(data, offset, fieldMappings)
		case 85: // full mode update
			offset = b.handleFullModeData(data, offset, fieldMappings)
		case 76: // lite mode update
			offset = b.handleLiteModeData(data, offset, fieldMappings)
		}
	}
}

func (b *binaryStrategy) handleSnapshotData(data []byte, offset int, fieldMappings map[string][]string) int {
	f := b.f
	if offset+2 >= len(data) {
		return offset
	}

	topicID := binary.BigEndian.Uint16(data[offset : offset+2])
	offset += 2

	if offset+1 >= len(data) {
		return offset
	}
	topicNameLen := data[offset]
	offset++

	if offset+int(topicNameLen) > len(data) {
		return offset
	}
	topicName := string(data[offset : offset+int(topicNameLen)])
	offset += int(topicNameLen)

	var dataType string
	var fieldNames []string

	switch {
	case strings.HasPrefix(topicName, "dp"):
		dataType = "depth"
		fieldNames = fieldMappings["depthvalue"]
		f.dpSym[topicID] = topicName
	case strings.HasPrefix(topicName, "if"):
		dataType = "index"
		fieldNames = fieldMappings["index_val"]
		f.indexSym[topicID] = topicName
	case strings.HasPrefix(topicName, "sf"):
		dataType = "scrips"
		fieldNames = fieldMappings["data_val"]
		f.scripsSym[topicID] = topicName
	default:
		return offset
	}
	cached := make(map[string]interface{})
	f.resp[topicName] = cached

	if offset+1 >= len(data) {
		return offset
	}
	fieldCount := data[offset]
	offset++

	for i := 0; i < int(fieldCount); i++ {
		if offset+4 > len(data) {
			break
		}
		value := int32(binary.BigEndian.Uint32(data[offset : offset+4]))
		offset += 4

		if value != binaryNullValue && i < len(fieldNames) {
			cached[fieldNames[i]] = value
		}
	}

	offset += 2

	if offset+3 <= len(data) {
		cached["multiplier"] = binary.BigEndian.Uint16(data[offset : offset+2])
		offset += 2
		cached["precision"] = data[offset]
		offset++
	}

	for _, valName := range []string{"exchange", "exchange_token", "symbol"} {
		if offset+1 <= len(data) {
			stringLen := int(data[offset])
			offset++
			if offset+stringLen <= len(data) {
				cached[valName] = string(data[offset : offset+stringLen])
				offset += stringLen
			}
		}
	}

	cached["type"] = dataType
	if symbol, exists := f.lookupSymbol(topicName); exists {
		cached["symbol"] = symbol
	}

	f.responseOutput(cached, dataType)

	if ltp, ok := cached["ltp"].(int32); ok {
		switch dataType {
		case "scrips":
			f.lastLtpScrips[topicName] = ltp
		case "index":
			f.lastLtpIndex[topicName] = ltp
		}
	}

	return offset
}

var fullModeTickRelevantScrips = map[string]bool{
	"ltp": true, "vol_traded_today": true, "bid_size": true, "ask_size": true,
	"bid_price": true, "ask_price": true, "last_traded_qty": true, "avg_trade_price": true,
	"low_price": true, "high_price": true, "open_price": true, "prev_close_price": true,
	"OI": true, "lower_ckt": true, "upper_ckt": true,
}

var fullModeTickRelevantIndex = map[string]bool{
	"ltp": true, "prev_close_price": true, "high_price": true, "low_price": true, "open_price": true,
}

func (b *binaryStrategy) handleFullModeData(data []byte, offset int, fieldMappings map[string][]string) int {
	f := b.f
	if offset+2 >= len(data) {
		return offset
	}

	topicID := binary.BigEndian.Uint16(data[offset : offset+2])
	offset += 2

	if offset+1 >= len(data) {
		return offset
	}
	fieldCount := data[offset]
	offset++

	// Resolve the topic once: scrips, then index, then depth.
	var (
		topicName  string
		dataType   string
		fieldNames []string
		relevant   map[string]bool // nil: every field counts as a tick
	)
	if name, ok := f.scripsSym[topicID]; ok {
		topicName, dataType, fieldNames, relevant = name, "scrips", fieldMappings["data_val"], fullModeTickRelevantScrips
	} else if name, ok := f.indexSym[topicID]; ok {
		topicName, dataType, fieldNames, relevant = name, "index", fieldMappings["index_val"], fullModeTickRelevantIndex
	} else if name, ok := f.dpSym[topicID]; ok {
		topicName, dataType, fieldNames = name, "depth", fieldMappings["depthvalue"]
	}

	f.updateTick = false
	cached := f.resp[topicName]
	if cached == nil {
		dataType = "" // no snapshot yet for this topic
	}

	for i := 0; i < int(fieldCount); i++ {
		if offset+4 > len(data) {
			break
		}
		value := int32(binary.BigEndian.Uint32(data[offset : offset+4]))
		offset += 4

		if dataType == "" || i >= len(fieldNames) || value == binaryNullValue {
			continue
		}
		fieldName := fieldNames[i]
		if existingValue, hasValue := cached[fieldName]; hasValue && existingValue == value {
			continue
		}
		cached[fieldName] = value
		if relevant == nil || relevant[fieldName] {
			f.updateTick = true
		}
	}

	if f.updateTick {
		if _, hasPrecision := cached["precision"]; !hasPrecision {
			cached["precision"] = uint8(2)
			cached["multiplier"] = uint16(100)
		}
		f.responseOutput(cached, dataType)
	}

	return offset
}

func (b *binaryStrategy) handleLiteModeData(data []byte, offset int, fieldMappings map[string][]string) int {
	f := b.f
	if offset+2 >= len(data) {
		return offset
	}

	topicID := binary.BigEndian.Uint16(data[offset : offset+2])
	offset += 2

	var (
		topicName  string
		dataType   string
		kind       string
		fieldNames []string
		lastLtp    map[string]int32
	)
	if name, ok := f.scripsSym[topicID]; ok {
		topicName, dataType, kind, fieldNames, lastLtp = name, "scrips", "sf", fieldMappings["data_val"], f.lastLtpScrips
	} else if name, ok := f.indexSym[topicID]; ok {
		topicName, dataType, kind, fieldNames, lastLtp = name, "index", "if", fieldMappings["index_val"], f.lastLtpIndex
	} else {
		return offset
	}

	if offset+4 > len(data) {
		return offset
	}
	value := int32(binary.BigEndian.Uint32(data[offset : offset+4]))
	offset += 4

	if value == binaryNullValue || len(fieldNames) == 0 || lastLtp[topicName] == value {
		return offset
	}
	lastLtp[topicName] = value

	cached := f.resp[topicName]
	if cached == nil {
		cached = make(map[string]interface{})
		f.resp[topicName] = cached
	}
	cached[fieldNames[0]] = value
	cached["type"] = kind
	f.responseOutput(cached, dataType)

	return offset
}
