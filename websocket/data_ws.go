package fyersgosdk

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// messageStrategy encodes outgoing frames and decodes incoming frames for one
// wire protocol. FyersDataSocket owns the connection and picks a strategy per
// connection from the subprotocol the server negotiated: binaryStrategy for
// the HSM binary protocol, protoStrategy for protobuf.
type messageStrategy interface {
	// sendOpcode is the websocket frame type used for outgoing messages.
	sendOpcode() int
	// convertSymbols maps user symbols to the keys sent to the server
	// (key -> user symbol). It reports its own errors and returns nil to abort.
	convertSymbols(symbols []string, dataType string) map[string]string
	// accessTokenMsg returns the auth frame, or nil when the handshake header
	// already authenticates the connection.
	accessTokenMsg() []byte
	modeMsg(lite bool) []byte
	subscriptionMsg(keys []string, dataType string) []byte
	unsubscriptionMsg(keys []string, dataType string) []byte
	responseMsg(data []byte)
}

type FyersDataSocket struct {
	url                  string
	protocol             string
	accessToken          string
	hsmToken             string
	logPath              string
	lite                 bool
	maxRetry             int
	source               string
	channelNum           int
	channels             []int
	runningChannels      map[int]bool
	dataType             string
	OnMessage            func(DataResponse)
	OnError              func(DataError)
	OnOpen               func()
	OnClose              func(DataClose)
	updateTick           bool
	ackCount             int
	wsRun                *websocket.Conn
	strategy             messageStrategy
	writeToFile          bool
	backgroundFlag       bool
	updateCount          int
	liteResp             map[string]interface{}
	channelSymbol        []string
	symbolDict           map[string]string
	scripsCount          map[string]int
	scripsPerChannel     map[int][]string
	restartFlag          bool
	reconnectAttempts    int
	reconnectDelay       int
	maxReconnectAttempts int
	mu                   sync.Mutex
	writeMu              sync.Mutex
	connected            bool
	messageQueue         chan []byte
	queueOnce            sync.Once
	stopChan             chan bool
	stopOnce             sync.Once

	scripsSym     map[uint16]string
	indexSym      map[uint16]string
	dpSym         map[uint16]string
	resp          map[string]map[string]interface{}
	fieldMappings map[string][]string

	lastLtpScrips map[string]int32
	lastLtpIndex  map[string]int32

	// symbolCache keeps the last good symbol conversion per request so a
	// reconnect can resubscribe even if the symbol-token API is down.
	symbolCache map[string]map[string]string
}

const readDeadlineDuration = 30 * time.Second

const (
	// symbolChunkSize caps the symbols sent in one (un)subscribe frame.
	symbolChunkSize = 1500
	// symbolChunkDelay spaces out consecutive (un)subscribe frames.
	symbolChunkDelay = 500 * time.Millisecond
)

var errNotConnected = errors.New("websocket not connected")

// NewFyersDataSocket creates a data socket. The optional protocol is the
// websocket subprotocol to request: PROTOCOL_PROTOBUF or PROTOCOL_BINARY. When
// omitted or empty, none is requested and the binary protocol is used.
func NewFyersDataSocket(
	accessToken string,
	logPath string,
	liteMode bool,
	writeToFile bool,
	reconnect bool,
	reconnectRetry int,
	onConnect func(),
	onClose func(DataClose),
	onError func(DataError),
	onMessage func(DataResponse),
	protocol ...string,
) *FyersDataSocket {
	var subprotocol string
	if len(protocol) > 0 {
		subprotocol = protocol[0]
	}
	fieldMappings, err := loadFieldMappingsOnce()
	if err != nil {
		fmt.Printf("Failed to load field mappings: %v\n", err)
		return nil
	}
	if reconnectRetry <= 0 {
		reconnectRetry = 5
	}
	maxReconnectAttempts := 50
	if reconnectRetry < maxReconnectAttempts {
		maxReconnectAttempts = reconnectRetry
	}
	return &FyersDataSocket{
		url:                  "wss://socket.fyers.in/versova-quotes/cug",
		protocol:             subprotocol,
		accessToken:          accessToken,
		hsmToken:             "",
		logPath:              logPath,
		lite:                 liteMode,
		maxRetry:             reconnectRetry,
		source:               "GoSDK-1.0.0",
		channelNum:           11,
		channels:             []int{},
		runningChannels:      make(map[int]bool),
		dataType:             "",
		OnMessage:            onMessage,
		OnError:              onError,
		OnOpen:               onConnect,
		OnClose:              onClose,
		updateTick:           false,
		ackCount:             0,
		wsRun:                nil,
		writeToFile:          writeToFile,
		backgroundFlag:       false,
		updateCount:          0,
		liteResp:             make(map[string]interface{}),
		channelSymbol:        []string{},
		symbolDict:           make(map[string]string),
		scripsCount:          make(map[string]int),
		scripsPerChannel:     make(map[int][]string),
		restartFlag:          reconnect,
		reconnectAttempts:    0,
		reconnectDelay:       0,
		maxReconnectAttempts: maxReconnectAttempts,
		connected:            false,
		messageQueue:         make(chan []byte, 1000),
		stopChan:             make(chan bool),
		scripsSym:            make(map[uint16]string),
		indexSym:             make(map[uint16]string),
		dpSym:                make(map[uint16]string),
		resp:                 make(map[string]map[string]interface{}),
		fieldMappings:        fieldMappings,
		lastLtpScrips:        make(map[string]int32),
		lastLtpIndex:         make(map[string]int32),
		symbolCache:          make(map[string]map[string]string),
	}
}

func loadFieldMappingsOnce() (map[string][]string, error) {
	_, filename, _, ok := runtime.Caller(0)
	if !ok {
		return nil, fmt.Errorf("failed to get current file path")
	}
	dir := filepath.Dir(filename)
	mapPath := filepath.Join(dir, "map.json")
	data, err := os.ReadFile(mapPath)
	if err != nil {
		return nil, err
	}
	var mapData map[string]interface{}
	err = json.Unmarshal(data, &mapData)
	if err != nil {
		return nil, err
	}
	fieldMappings := make(map[string][]string)
	if dataVal, ok := mapData["data_val"].([]interface{}); ok {
		fieldMappings["data_val"] = make([]string, len(dataVal))
		for i, v := range dataVal {
			fieldMappings["data_val"][i] = v.(string)
		}
	}
	if indexVal, ok := mapData["index_val"].([]interface{}); ok {
		fieldMappings["index_val"] = make([]string, len(indexVal))
		for i, v := range indexVal {
			fieldMappings["index_val"][i] = v.(string)
		}
	}
	if depthVal, ok := mapData["depthvalue"].([]interface{}); ok {
		fieldMappings["depthvalue"] = make([]string, len(depthVal))
		for i, v := range depthVal {
			fieldMappings["depthvalue"][i] = v.(string)
		}
	}
	return fieldMappings, nil
}

var (
	marshalMappings     map[string][]string
	marshalMappingsOnce sync.Once
)

func getMappingsForMarshal() map[string][]string {
	marshalMappingsOnce.Do(func() {
		marshalMappings, _ = loadFieldMappingsOnce()
	})
	return marshalMappings
}

func buildOrderedKeys(resp map[string]interface{}, mappings map[string][]string) []string {
	if mappings == nil {
		keys := make([]string, 0, len(resp))
		for k := range resp {
			keys = append(keys, k)
		}
		return keys
	}
	seen := make(map[string]bool)
	ordered := make([]string, 0, len(resp))

	dataType, _ := resp["type"].(string)
	var fieldOrder []string
	switch dataType {
	case "sf", "scrips":
		fieldOrder = mappings["data_val"]
	case "if":
		fieldOrder = mappings["index_val"]
	case "dp":
		fieldOrder = mappings["depthvalue"]
	}

	for _, key := range fieldOrder {
		if _, exists := resp[key]; exists {
			ordered = append(ordered, key)
			seen[key] = true
		}
	}
	for _, key := range []string{"ch", "chp"} {
		if _, exists := resp[key]; exists && !seen[key] {
			ordered = append(ordered, key)
			seen[key] = true
		}
	}
	for _, key := range []string{"symbol", "type"} {
		if _, exists := resp[key]; exists && !seen[key] {
			ordered = append(ordered, key)
			seen[key] = true
		}
	}
	var remainder []string
	for key := range resp {
		if !seen[key] {
			remainder = append(remainder, key)
		}
	}
	sort.Strings(remainder)
	ordered = append(ordered, remainder...)
	return ordered
}

func MarshalDataResponseInOrder(resp map[string]interface{}) ([]byte, error) {
	if resp == nil {
		return []byte("null"), nil
	}
	mappings := getMappingsForMarshal()
	orderedKeys := buildOrderedKeys(resp, mappings)
	var buf strings.Builder
	buf.Grow(512)
	buf.WriteByte('{')
	for i, key := range orderedKeys {
		if i > 0 {
			buf.WriteByte(',')
		}
		keyBytes, _ := json.Marshal(key)
		buf.Write(keyBytes)
		buf.WriteByte(':')
		valBytes, err := json.Marshal(resp[key])
		if err != nil {
			return nil, err
		}
		buf.Write(valBytes)
	}
	buf.WriteByte('}')
	return []byte(buf.String()), nil
}

func FormatDataResponseInOrder(resp map[string]interface{}) string {
	b, err := MarshalDataResponseInOrder(resp)
	if err != nil {
		return fmt.Sprintf("%v", resp)
	}
	return string(b)
}

type DataResponse map[string]interface{}

func (d DataResponse) String() string {
	return FormatDataResponseInOrder(map[string]interface{}(d))
}

type DataError map[string]interface{}

func (d DataError) String() string {
	b, err := json.Marshal(map[string]interface{}(d))
	if err != nil {
		return fmt.Sprintf("%v", map[string]interface{}(d))
	}
	return string(b)
}

type DataClose map[string]interface{}

func (d DataClose) String() string {
	b, err := json.Marshal(map[string]interface{}(d))
	if err != nil {
		return fmt.Sprintf("%v", map[string]interface{}(d))
	}
	return string(b)
}

func (f *FyersDataSocket) AccessTokenToHSMToken() bool {
	if !strings.Contains(f.accessToken, ":") {
		fmt.Printf("Access token format error: expected format 'APPID:TOKEN', got: %s\n", f.accessToken)
		if f.OnError != nil {
			f.OnError(DataError{
				"type":    AUTH_TYPE,
				"code":    AUTH_ERROR_CODE,
				"message": INVALID_TOKEN,
				"s":       ERROR,
			})
		}
		return false
	}

	parts := strings.Split(f.accessToken, ":")
	if len(parts) != 2 {
		fmt.Printf("Access token format error: expected exactly one colon, got: %s\n", f.accessToken)
		if f.OnError != nil {
			f.OnError(DataError{
				"type":    AUTH_TYPE,
				"code":    AUTH_ERROR_CODE,
				"message": INVALID_TOKEN,
				"s":       ERROR,
			})
		}
		return false
	}

	tokenPart := parts[1]

	tokenParts := strings.Split(tokenPart, ".")
	if len(tokenParts) != 3 {
		fmt.Printf("JWT token format error: expected 3 parts, got %d\n", len(tokenParts))
		if f.OnError != nil {
			f.OnError(DataError{
				"type":    AUTH_TYPE,
				"code":    AUTH_ERROR_CODE,
				"message": INVALID_TOKEN,
				"s":       ERROR,
			})
		}
		return false
	}

	payloadB64 := tokenParts[1]

	if len(payloadB64)%4 != 0 {
		payloadB64 += strings.Repeat("=", 4-len(payloadB64)%4)
	}

	payloadBytes, err := base64.URLEncoding.DecodeString(payloadB64)
	if err != nil {
		fmt.Printf("Base64 decode error: %v\n", err)
		if f.OnError != nil {
			f.OnError(DataError{
				"type":    AUTH_TYPE,
				"code":    AUTH_ERROR_CODE,
				"message": INVALID_TOKEN,
				"s":       ERROR,
			})
		}
		return false
	}

	var payload map[string]interface{}
	err = json.Unmarshal(payloadBytes, &payload)
	if err != nil {
		fmt.Printf("JSON unmarshal error: %v\n", err)
		if f.OnError != nil {
			f.OnError(DataError{
				"type":    AUTH_TYPE,
				"code":    AUTH_ERROR_CODE,
				"message": INVALID_TOKEN,
				"s":       ERROR,
			})
		}
		return false
	}

	if exp, exists := payload["exp"]; exists {
		expTime := int64(exp.(float64))
		currentTime := time.Now().Unix()
		if expTime-currentTime < 0 {
			if f.OnError != nil {
				f.OnError(DataError{
					"type":    AUTH_TYPE,
					"code":    TOKEN_EXPIRED,
					"message": TOKEN_EXPIRED_MSG,
					"s":       ERROR,
				})
			}
			fmt.Printf("Token expired: exp=%d, current=%d\n", expTime, currentTime)
			return false
		}
	}

	// The token must still carry hsm_key, but the connect message now sends the
	// full access token (APPID:JWT, as supplied) as the session id, not hsm_key.
	if _, exists := payload["hsm_key"]; exists {
		f.hsmToken = f.accessToken
		return true
	}

	fmt.Printf("hsm_key not found in token payload\n")
	if f.OnError != nil {
		f.OnError(DataError{
			"type":    AUTH_TYPE,
			"code":    AUTH_ERROR_CODE,
			"message": INVALID_TOKEN,
			"s":       ERROR,
		})
	}
	return false
}

// newStrategy returns the message strategy for the negotiated subprotocol.
func (f *FyersDataSocket) newStrategy(subprotocol string) messageStrategy {
	if subprotocol == PROTOCOL_PROTOBUF {
		return newProtoStrategy(f)
	}
	return &binaryStrategy{f: f}
}

// currentStrategy returns the strategy of the live connection, or nil before
// the first successful Connect.
func (f *FyersDataSocket) currentStrategy() messageStrategy {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.strategy
}

func (f *FyersDataSocket) Connect() error {
	if !f.AccessTokenToHSMToken() {
		return fmt.Errorf("failed to get HSM token")
	}

	switch f.protocol {
	case "", PROTOCOL_BINARY, PROTOCOL_PROTOBUF:
	default:
		return fmt.Errorf("invalid protocol %q: use %q or %q", f.protocol, PROTOCOL_PROTOBUF, PROTOCOL_BINARY)
	}

	dialer := websocket.Dialer{}
	if f.protocol != "" {
		dialer.Subprotocols = []string{f.protocol}
	}
	header := http.Header{"Authorization": []string{f.accessToken}}
	conn, _, err := dialer.Dial(f.url, header)
	if err != nil {
		return err
	}
	// No fallback: a caller that asked for protobuf must not silently get binary.
	if f.protocol == PROTOCOL_PROTOBUF && conn.Subprotocol() != PROTOCOL_PROTOBUF {
		conn.Close()
		return fmt.Errorf("server did not accept protobuf (negotiated subprotocol: %q)", conn.Subprotocol())
	}
	strategy := f.newStrategy(conn.Subprotocol())

	f.mu.Lock()
	f.wsRun = conn
	f.strategy = strategy
	f.connected = true
	f.reconnectAttempts = 0
	f.reconnectDelay = 0
	f.mu.Unlock()

	f.queueOnce.Do(func() { go f.processMessageQueue() })

	if authMsg := strategy.accessTokenMsg(); authMsg != nil {
		if err := f.send(authMsg); err != nil {
			return err
		}
	}

	if err := f.send(strategy.modeMsg(f.lite)); err != nil {
		return err
	}

	go f.readMessages()

	if f.OnOpen != nil {
		f.OnOpen()
	}

	return nil
}

// write sends one frame on the live connection. gorilla/websocket allows a
// single concurrent writer, so every write goes through writeMu.
func (f *FyersDataSocket) write(messageType int, data []byte) error {
	f.mu.Lock()
	conn, connected := f.wsRun, f.connected
	f.mu.Unlock()
	if conn == nil || !connected {
		return errNotConnected
	}
	f.writeMu.Lock()
	defer f.writeMu.Unlock()
	return conn.WriteMessage(messageType, data)
}

// send writes data with the frame type of the active strategy.
func (f *FyersDataSocket) send(data []byte) error {
	strategy := f.currentStrategy()
	if strategy == nil {
		return errNotConnected
	}
	return f.write(strategy.sendOpcode(), data)
}

func (f *FyersDataSocket) emitMessage(msg DataResponse) {
	if f.OnMessage != nil {
		f.OnMessage(msg)
	}
}

func (f *FyersDataSocket) emitError(msg DataError) {
	if f.OnError != nil {
		f.OnError(msg)
	}
}

// responseOutput formats a cached feed and delivers it to OnMessage.
func (f *FyersDataSocket) responseOutput(cached map[string]interface{}, dataType string) {
	if out := f.applyPrecisionAndMultiplier(cached, dataType); out != nil {
		f.emitMessage(DataResponse(out))
	}
}

// lookupSymbol returns the user symbol subscribed for a server key.
func (f *FyersDataSocket) lookupSymbol(key string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	symbol, ok := f.symbolDict[key]
	return symbol, ok
}

func (f *FyersDataSocket) readMessages() {
	for {
		select {
		case <-f.stopChan:
			return
		default:
		}

		f.mu.Lock()
		conn := f.wsRun
		f.mu.Unlock()
		if conn == nil {
			return
		}

		conn.SetReadDeadline(time.Now().Add(readDeadlineDuration))
		_, message, err := conn.ReadMessage()
		if err != nil {
			f.mu.Lock()
			f.wsRun = nil
			f.connected = false
			restartFlag := f.restartFlag
			maxAttempts := f.maxReconnectAttempts
			f.mu.Unlock()

			if f.OnError != nil {
				errMsg := err.Error()
				if strings.Contains(errMsg, "timeout") || strings.Contains(errMsg, "deadline") {
					errMsg = "Connection timed out"
				}
				f.OnError(DataError{"error": errMsg})
			}

			if !restartFlag {
				if f.OnClose != nil {
					f.OnClose(DataClose{
						"code":    SUCCESS_CODE,
						"message": CONNECTION_CLOSED,
						"s":       SUCCESS,
					})
				}
				return
			}

			f.runReconnectLoop(maxAttempts)
			return
		}

		if strategy := f.currentStrategy(); strategy != nil {
			strategy.responseMsg(message)
		}
	}
}

func (f *FyersDataSocket) runReconnectLoop(maxAttempts int) {
	for {
		select {
		case <-f.stopChan:
			return
		default:
		}

		f.mu.Lock()
		attempts := f.reconnectAttempts
		f.mu.Unlock()

		if attempts >= maxAttempts {
			if f.OnClose != nil {
				f.OnClose(DataClose{
					"code":    SUCCESS_CODE,
					"message": MAX_RECONNECT_ATTEMPTS_REACHED,
					"s":       ERROR,
				})
			}
			return
		}

		f.mu.Lock()
		delay := f.reconnectDelay
		if attempts%5 == 0 {
			f.reconnectDelay += 5
			delay = f.reconnectDelay
		}
		f.mu.Unlock()

		if delay > 0 {
			select {
			case <-f.stopChan:
				return
			case <-time.After(time.Duration(delay) * time.Second):
			}
		}

		f.mu.Lock()
		f.reconnectAttempts++
		f.scripsPerChannel[f.channelNum] = nil
		f.clearTopicIDMapsLocked()
		f.mu.Unlock()

		if err := f.Connect(); err == nil {
			return
		}
	}
}

func (f *FyersDataSocket) clearTopicIDMapsLocked() {
	f.scripsSym = make(map[uint16]string)
	f.indexSym = make(map[uint16]string)
	f.dpSym = make(map[uint16]string)
	f.resp = make(map[string]map[string]interface{})
	f.symbolDict = make(map[string]string)
	f.liteResp = make(map[string]interface{})
	f.lastLtpScrips = make(map[string]int32)
	f.lastLtpIndex = make(map[string]int32)
}

type FloatSDK float64

func (f FloatSDK) MarshalJSON() ([]byte, error) {
	v := float64(f)
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return json.Marshal(v)
	}
	if v == math.Trunc(v) {
		return []byte(fmt.Sprintf("%.1f", v)), nil
	}
	return json.Marshal(v)
}

// rawNumber converts an integer feed value (int32 from the binary protocol,
// int64 from protobuf, or a precision/multiplier field) to float64.
func rawNumber(v interface{}) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int32:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint8:
		return float64(n), true
	case uint16:
		return float64(n), true
	case uint32:
		return float64(n), true
	case uint64:
		return float64(n), true
	default:
		return 0, false
	}
}

func asFloat64(v interface{}) (float64, bool) {
	if n, ok := rawNumber(v); ok {
		return n, true
	}
	switch n := v.(type) {
	case float64:
		return n, true
	case FloatSDK:
		return float64(n), true
	default:
		return 0, false
	}
}

var scripsPrecisionFields = map[string]bool{
	"ltp": true, "bid_price": true, "ask_price": true, "avg_trade_price": true,
	"low_price": true, "high_price": true, "open_price": true, "prev_close_price": true,
}

// indexPrecisionPositions are the index_val positions holding prices.
var indexPrecisionPositions = map[int]bool{0: true, 1: true, 3: true, 4: true, 5: true}

// depthPricePositions is the number of leading depthvalue fields holding prices.
const depthPricePositions = 10

// applyPrecisionAndMultiplier converts a cached feed into the user-facing
// response. It returns nil when there is nothing to send.
func (f *FyersDataSocket) applyPrecisionAndMultiplier(response map[string]interface{}, dataType string) map[string]interface{} {
	precision, precisionOk := rawNumber(response["precision"])
	multiplier, multiplierOk := rawNumber(response["multiplier"])

	if !precisionOk || !multiplierOk {
		return response
	}

	scale := math.Pow(10, precision) * multiplier
	scaled := func(value interface{}) interface{} {
		if n, ok := rawNumber(value); ok {
			return FloatSDK(n / scale)
		}
		return value
	}

	newResponse := make(map[string]interface{})

	if f.lite {
		// A snapshot can arrive without ltp; skip it, the next tick fills it.
		ltp, exists := response["ltp"]
		if !exists {
			return nil
		}
		newResponse["ltp"] = scaled(ltp)

		if symbol, exists := response["symbol"]; exists {
			symbolStr, _ := symbol.(string)
			if symbolStr != "" && !strings.Contains(symbolStr, ":") {
				if exchange, hasExchange := response["exchange"]; hasExchange {
					if exStr, ok := exchange.(string); ok && exStr != "" {
						symbolStr = exStr + ":" + symbolStr
					} else {
						symbolStr = "NSE:" + symbolStr
					}
				} else {
					symbolStr = "NSE:" + symbolStr
				}
			}
			newResponse["symbol"] = symbolStr
		}
		newResponse["type"] = "sf"
		return newResponse
	}

	switch dataType {
	case "scrips":
		for _, fieldName := range f.fieldMappings["data_val"] {
			if value, exists := response[fieldName]; exists {
				if scripsPrecisionFields[fieldName] {
					newResponse[fieldName] = scaled(value)
				} else {
					newResponse[fieldName] = value
				}
			}
		}
		newResponse["lower_ckt"] = 0
		newResponse["upper_ckt"] = 0
		delete(newResponse, "OI")
		delete(newResponse, "Yhigh")
		delete(newResponse, "Ylow")
		newResponse["type"] = "sf"
		if symbolStr, ok := newResponse["symbol"].(string); ok && !strings.Contains(symbolStr, ":") {
			newResponse["symbol"] = "NSE:" + symbolStr
		}
		if ltp, ltpOk := asFloat64(newResponse["ltp"]); ltpOk {
			if prevClose, prevCloseOk := asFloat64(newResponse["prev_close_price"]); prevCloseOk && prevClose != 0 {
				change := ltp - prevClose
				changePercent := (change / prevClose) * 100
				newResponse["ch"] = FloatSDK(math.Round(change*10000) / 10000)
				newResponse["chp"] = FloatSDK(math.Round(changePercent*10000) / 10000)
			}
		}
	case "index":
		for i, fieldName := range f.fieldMappings["index_val"] {
			if value, exists := response[fieldName]; exists {
				if indexPrecisionPositions[i] {
					newResponse[fieldName] = scaled(value)
				} else {
					newResponse[fieldName] = value
				}
			}
		}
		newResponse["type"] = "if"
		if ltp, ltpOk := asFloat64(newResponse["ltp"]); ltpOk {
			if prevClose, prevCloseOk := asFloat64(newResponse["prev_close_price"]); prevCloseOk && prevClose != 0 {
				change := ltp - prevClose
				changePercent := (change / prevClose) * 100
				newResponse["ch"] = FloatSDK(math.Round(change*100) / 100)
				newResponse["chp"] = FloatSDK(math.Round(changePercent*100) / 100)
			}
		}
		// Index volume is optional: send it only when present and non-zero.
		if vol, ok := rawNumber(response["vol_traded_today"]); ok && vol != 0 {
			newResponse["vol_traded_today"] = response["vol_traded_today"]
			if diff, ok := rawNumber(response["vtt_diff"]); ok && diff != 0 {
				newResponse["vtt_diff"] = response["vtt_diff"]
			}
		}
	case "depth":
		for i, fieldName := range f.fieldMappings["depthvalue"] {
			if value, exists := response[fieldName]; exists {
				if i < depthPricePositions {
					newResponse[fieldName] = scaled(value)
				} else {
					newResponse[fieldName] = value
				}
			}
		}
		newResponse["type"] = "dp"
	}
	return newResponse
}

func (f *FyersDataSocket) processMessageQueue() {
	for {
		select {
		case msg := <-f.messageQueue:
			if err := f.send(msg); err != nil && !errors.Is(err, errNotConnected) {
				f.emitError(DataError{"error": err.Error()})
			}
		case <-f.stopChan:
			return
		}
	}
}

// enqueueInChunks queues one frame per symbolChunkSize keys.
func (f *FyersDataSocket) enqueueInChunks(keys []string, build func(chunk []string) []byte) {
	for start := 0; start < len(keys); start += symbolChunkSize {
		if start > 0 {
			time.Sleep(symbolChunkDelay)
		}
		end := start + symbolChunkSize
		if end > len(keys) {
			end = len(keys)
		}
		f.messageQueue <- build(keys[start:end])
	}
}

// Subscribe subscribes to symbols. dataType is "SymbolUpdate" or "DepthUpdate".
// Call it from the onConnect callback so it runs again after a reconnect.
func (f *FyersDataSocket) Subscribe(symbols []string, dataType string) {
	strategy := f.currentStrategy()
	if strategy == nil {
		f.emitError(DataError{"error": errNotConnected.Error()})
		return
	}
	f.dataType = dataType

	dataDict := strategy.convertSymbols(symbols, dataType)
	if dataDict == nil {
		return
	}

	keys := make([]string, 0, len(dataDict))
	f.mu.Lock()
	for key, userSym := range dataDict {
		f.symbolDict[key] = userSym
		keys = append(keys, key)
	}
	f.mu.Unlock()

	f.enqueueInChunks(keys, func(chunk []string) []byte {
		return strategy.subscriptionMsg(chunk, dataType)
	})
}

// Unsubscribe unsubscribes from symbols previously subscribed with dataType.
func (f *FyersDataSocket) Unsubscribe(symbols []string, dataType string) {
	strategy := f.currentStrategy()
	if strategy == nil {
		f.emitError(DataError{"error": errNotConnected.Error()})
		return
	}

	dataDict := strategy.convertSymbols(symbols, dataType)
	if dataDict == nil {
		return
	}

	keys := make([]string, 0, len(dataDict))
	for key := range dataDict {
		keys = append(keys, key)
	}

	f.enqueueInChunks(keys, func(chunk []string) []byte {
		return strategy.unsubscriptionMsg(chunk, dataType)
	})
}

func (f *FyersDataSocket) KeepRunning() {

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			err := f.write(websocket.TextMessage, []byte("ping"))
			if err != nil && !errors.Is(err, errNotConnected) {
				f.emitError(DataError{"error": err.Error()})
			}
		case <-f.stopChan:
			return
		}
	}
}

func (f *FyersDataSocket) CloseConnection() {

	f.mu.Lock()
	f.restartFlag = false
	if f.wsRun != nil {
		f.wsRun.Close()
		f.wsRun = nil
	}
	f.connected = false
	f.scripsPerChannel[f.channelNum] = nil
	f.clearTopicIDMapsLocked()
	f.mu.Unlock()

	f.stopOnce.Do(func() { close(f.stopChan) })

	if f.OnClose != nil {
		f.OnClose(DataClose{
			"code":    SUCCESS_CODE,
			"message": CONNECTION_CLOSED,
			"s":       SUCCESS,
		})
	}
}

func (f *FyersDataSocket) IsConnected() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.connected && f.wsRun != nil
}
