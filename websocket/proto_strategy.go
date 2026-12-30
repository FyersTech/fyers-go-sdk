package fyersgosdk

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/FyersDev/fyers-go-sdk/proto/gencode"
	"github.com/gorilla/websocket"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// protoStrategy speaks the protobuf protocol: requests go out as JSON text
// frames, responses arrive as protobuf ClientResponse messages, and feeds are
// keyed by token instead of topic id. The handshake Authorization header
// authenticates the connection, so no auth frame is sent.
type protoStrategy struct {
	f *FyersDataSocket
	// depth caches the order book per feed key, separate from f.resp (the
	// quote cache) so a token subscribed for both full and depth keeps both.
	depth map[string]map[string]interface{}
}

// Protobuf request types.
const (
	protoReqSubscribe   = 2
	protoReqUnsubscribe = 3
	protoReqChannelMode = 6
)

// depthLevels is the number of book levels reported per side.
const depthLevels = 5

func newProtoStrategy(f *FyersDataSocket) *protoStrategy {
	return &protoStrategy{f: f, depth: make(map[string]map[string]interface{})}
}

type protoRequest struct {
	Type int         `json:"type"`
	Data interface{} `json:"data"`
}

type protoSymbol struct {
	FeedType  gencode.FeedType `json:"feed_type"`
	SymTicker string           `json:"sym_ticker"`
}

type protoSymbolsData struct {
	Symbols []protoSymbol `json:"symbols"`
	Channel int           `json:"channel"`
}

type protoModeData struct {
	Channels []int               `json:"channels"`
	Mode     gencode.ChannelMode `json:"mode"`
}

func (p *protoStrategy) sendOpcode() int {
	return websocket.TextMessage
}

// convertSymbols returns an identity mapping: the server takes user symbols as is.
func (p *protoStrategy) convertSymbols(symbols []string, _ string) map[string]string {
	dict := make(map[string]string, len(symbols))
	for _, s := range symbols {
		dict[s] = s
	}
	return dict
}

func (p *protoStrategy) accessTokenMsg() []byte {
	return nil
}

func (p *protoStrategy) modeMsg(lite bool) []byte {
	mode := gencode.ChannelMode_MODE_FULL
	if lite {
		mode = gencode.ChannelMode_MODE_LITE
	}
	return marshalProtoRequest(protoReqChannelMode, protoModeData{
		Channels: []int{p.f.channelNum},
		Mode:     mode,
	})
}

func (p *protoStrategy) subscriptionMsg(keys []string, dataType string) []byte {
	return marshalProtoRequest(protoReqSubscribe, p.symbolsData(keys, dataType))
}

func (p *protoStrategy) unsubscriptionMsg(keys []string, dataType string) []byte {
	return marshalProtoRequest(protoReqUnsubscribe, p.symbolsData(keys, dataType))
}

func (p *protoStrategy) symbolsData(symbols []string, dataType string) protoSymbolsData {
	data := protoSymbolsData{Symbols: make([]protoSymbol, len(symbols)), Channel: p.f.channelNum}
	for i, s := range symbols {
		data.Symbols[i] = protoSymbol{FeedType: feedTypeFor(s, dataType), SymTicker: s}
	}
	return data
}

// feedTypeFor picks the feed for a symbol: "-INDEX" symbols are always index
// feeds, otherwise DepthUpdate means depth and anything else scrip.
func feedTypeFor(symbol, dataType string) gencode.FeedType {
	if symbol[strings.LastIndex(symbol, "-")+1:] == "INDEX" {
		return gencode.FeedType_FEED_INDEX
	}
	if dataType == "DepthUpdate" {
		return gencode.FeedType_FEED_DEPTH
	}
	return gencode.FeedType_FEED_SCRIP
}

func marshalProtoRequest(reqType int, data interface{}) []byte {
	// Marshal cannot fail: the payloads are plain structs of ints and strings.
	b, _ := json.Marshal(protoRequest{Type: reqType, Data: data})
	return b
}

// ---- response parsing ----

func (p *protoStrategy) responseMsg(data []byte) {
	var resp gencode.ClientResponse
	if err := proto.Unmarshal(data, &resp); err != nil {
		return // not a protobuf frame (e.g. a text pong)
	}

	switch resp.GetType() {
	case gencode.ResponseType_RESPONSE_AUTH:
		p.reply(resp.GetAuth().GetSuccess(), AUTH_TYPE, AUTH_SUCCESS, AUTH_ERROR_CODE, AUTH_FAIL)
	case gencode.ResponseType_RESPONSE_SUBSCRIBE:
		p.reply(resp.GetSubscribe().GetSuccess(), SUBS_TYPE, SUBSCRIBE_SUCCESS, SUBS_ERROR_CODE, SUBSCRIBE_FAIL)
	case gencode.ResponseType_RESPONSE_UNSUBSCRIBE:
		p.reply(resp.GetUnsubscribe().GetSuccess(), UNSUBS_TYPE, UNSUBSCRIBE_SUCCESS, UNSUBS_ERROR_CODE, UNSUBSCRIBE_FAIL)
	case gencode.ResponseType_RESPONSE_CHANNEL_PAUSE:
		p.reply(resp.GetChannelPause().GetSuccess(), CH_PAUSE_TYPE, CHANNEL_PAUSED, PAUSE_ERROR_CODE, CHANNEL_CHANGE_FAIL)
	case gencode.ResponseType_RESPONSE_CHANNEL_RESUME:
		p.reply(resp.GetChannelResume().GetSuccess(), CH_RESUME_TYPE, CHANNEL_RESUMED, RESUME_ERROR_CODE2, CHANNEL_CHANGE_FAIL)
	case gencode.ResponseType_RESPONSE_CHANNEL_MODE:
		p.handleChannelMode(resp.GetChannelMode().GetSuccess())
	case gencode.ResponseType_RESPONSE_DATA_FEED:
		p.handleDataFeed(resp.GetFeeds())
	case gencode.ResponseType_RESPONSE_CUSTOM_MESSAGE:
		p.handleCustomMessage(resp.GetCustomMessage())
	}
}

// reply reports a request acknowledgement to OnMessage or OnError.
func (p *protoStrategy) reply(success bool, msgType, okMsg string, errCode int, errMsg string) {
	if success {
		p.f.emitMessage(DataResponse{
			"type":    msgType,
			"code":    SUCCESS_CODE,
			"message": okMsg,
			"s":       SUCCESS,
		})
		return
	}
	p.f.emitError(DataError{
		"type":    msgType,
		"code":    errCode,
		"message": errMsg,
		"s":       ERROR,
	})
}

func (p *protoStrategy) handleChannelMode(success bool) {
	if !success {
		p.f.emitError(DataError{
			"code":    MODE_ERROR_CODE,
			"message": MODE_CHANGE_ERROR,
			"s":       ERROR,
		})
		return
	}
	msgType, message := FULL_MODE_TYPE, FULL_MODE
	if p.f.lite {
		msgType, message = LITE_MODE_TYPE, LITE_MODE
	}
	p.f.emitMessage(DataResponse{
		"type":    msgType,
		"code":    SUCCESS_CODE,
		"message": message,
		"s":       SUCCESS,
	})
}

// protoRefTypeToType maps the request a custom message refers to onto the
// SDK's "type" string. Unmapped values fall back to CUSTOM_MSG_TYPE.
var protoRefTypeToType = map[gencode.ResponseType]string{
	gencode.ResponseType_RESPONSE_AUTH:           AUTH_TYPE,
	gencode.ResponseType_RESPONSE_SUBSCRIBE:      SUBS_TYPE,
	gencode.ResponseType_RESPONSE_UNSUBSCRIBE:    UNSUBS_TYPE,
	gencode.ResponseType_RESPONSE_CHANNEL_PAUSE:  CH_PAUSE_TYPE,
	gencode.ResponseType_RESPONSE_CHANNEL_RESUME: CH_RESUME_TYPE,
}

// handleCustomMessage delivers a server-initiated message to OnError,
// matching the binary protocol's custom message (wire type 51).
func (p *protoStrategy) handleCustomMessage(msg *gencode.CustomMessageResponse) {
	if msg == nil {
		return
	}
	msgType, ok := protoRefTypeToType[msg.GetRefType()]
	if !ok {
		msgType = CUSTOM_MSG_TYPE
	}
	p.f.emitError(DataError{
		"type":    msgType,
		"code":    int(msg.GetCode()),
		"message": msg.GetMessage(),
		"s":       ERROR,
	})
}

// handleDataFeed routes each feed by what it carries, so a token subscribed
// for both full and depth (one merged feed) updates both caches:
//
//	quote side: quote/eq/dq present -> scrip or index (instrument.index)
//	depth side: instrument.depth     -> depth cache
//
// Depth uses the instrument flag, not the presence of Depth: full feeds also
// carry a Depth (tbq/tsq only), and a depth snapshot may carry an empty one.
// Snapshots build a fresh cache entry; updates change only changed fields.
func (p *protoStrategy) handleDataFeed(msg *gencode.SocketMessage) {
	isSnapshot := msg.GetSnapshot()

	for key, feed := range msg.GetFeeds() {
		inst := feed.GetInstrument()

		if feed.GetQuote() != nil || feed.GetEq() != nil || feed.GetDq() != nil {
			switch {
			case isSnapshot:
				p.snapshotQuote(key, feed, inst.GetIndex())
			case inst.GetLite():
				p.liteUpdate(key, feed, inst.GetIndex())
			default:
				p.updateQuote(key, feed, inst.GetIndex())
			}
		}

		if inst.GetDepth() && feed.GetDepth() != nil {
			if isSnapshot {
				p.snapshotDepth(key, feed)
			} else {
				p.updateDepth(key, feed)
			}
		}
	}
}

// quoteField reads one cached field from a feed. All values are stored as
// int64 so a field fed from two wrapper types compares equal across ticks.
type quoteField struct {
	key     string
	get     func(*gencode.MarketFeed) (int64, bool)
	nonZero bool // updates ignore a zero value
	always  bool // updates tick even when the value is unchanged
}

func i64(w *wrapperspb.Int64Value) (int64, bool)  { return w.GetValue(), w != nil }
func u32(w *wrapperspb.UInt32Value) (int64, bool) { return int64(w.GetValue()), w != nil }
func u64(w *wrapperspb.UInt64Value) (int64, bool) { return int64(w.GetValue()), w != nil }

// scripFields lists the scrip fields in apply order: eq.op is overridden by dq.do.
var scripFields = []quoteField{
	{key: "ltp", get: func(m *gencode.MarketFeed) (int64, bool) { return i64(m.GetQuote().GetLtp()) }},
	{key: "vol_traded_today", get: func(m *gencode.MarketFeed) (int64, bool) { return u64(m.GetQuote().GetVtt()) }},
	{key: "last_traded_time", get: func(m *gencode.MarketFeed) (int64, bool) { return u32(m.GetQuote().GetLtt()) }},
	{key: "exch_feed_time", get: func(m *gencode.MarketFeed) (int64, bool) { return u32(m.GetQuote().GetEft()) }},
	{key: "last_traded_qty", get: func(m *gencode.MarketFeed) (int64, bool) { return u32(m.GetQuote().GetLtq()) }},
	{key: "OI", get: func(m *gencode.MarketFeed) (int64, bool) { return u64(m.GetQuote().GetOi()) }, nonZero: true},
	{key: "tot_buy_qty", get: func(m *gencode.MarketFeed) (int64, bool) { return u64(m.GetDepth().GetTbq()) }},
	{key: "tot_sell_qty", get: func(m *gencode.MarketFeed) (int64, bool) { return u64(m.GetDepth().GetTsq()) }},
	{key: "bid_size", get: func(m *gencode.MarketFeed) (int64, bool) { return u32(m.GetEq().GetBs()) }},
	{key: "ask_size", get: func(m *gencode.MarketFeed) (int64, bool) { return u32(m.GetEq().GetAs()) }},
	{key: "bid_price", get: func(m *gencode.MarketFeed) (int64, bool) { return u32(m.GetEq().GetBp()) }},
	{key: "ask_price", get: func(m *gencode.MarketFeed) (int64, bool) { return u32(m.GetEq().GetAp()) }},
	{key: "avg_trade_price", get: func(m *gencode.MarketFeed) (int64, bool) { return i64(m.GetEq().GetAtp()) }},
	{key: "Yhigh", get: func(m *gencode.MarketFeed) (int64, bool) { return i64(m.GetEq().GetYh()) }},
	{key: "Ylow", get: func(m *gencode.MarketFeed) (int64, bool) { return i64(m.GetEq().GetYl()) }},
	{key: "lower_ckt", get: func(m *gencode.MarketFeed) (int64, bool) { return u32(m.GetEq().GetLc()) }, nonZero: true},
	{key: "upper_ckt", get: func(m *gencode.MarketFeed) (int64, bool) { return u32(m.GetEq().GetUc()) }, nonZero: true},
	{key: "open_price", get: func(m *gencode.MarketFeed) (int64, bool) { return u32(m.GetEq().GetOp()) }},
	{key: "prev_close_price", get: func(m *gencode.MarketFeed) (int64, bool) { return u32(m.GetEq().GetPc()) }},
	{key: "high_price", get: func(m *gencode.MarketFeed) (int64, bool) { return i64(m.GetDq().GetDh()) }},
	{key: "low_price", get: func(m *gencode.MarketFeed) (int64, bool) { return i64(m.GetDq().GetDl()) }},
	{key: "open_price", get: func(m *gencode.MarketFeed) (int64, bool) { return i64(m.GetDq().GetDo()) }},
}

var indexFields = []quoteField{
	{key: "ltp", get: func(m *gencode.MarketFeed) (int64, bool) { return i64(m.GetQuote().GetLtp()) }},
	{key: "exch_feed_time", get: func(m *gencode.MarketFeed) (int64, bool) { return u32(m.GetQuote().GetEft()) }},
	{key: "vol_traded_today", get: func(m *gencode.MarketFeed) (int64, bool) { return u64(m.GetQuote().GetVtt()) }, always: true},
	{key: "vtt_diff", get: func(m *gencode.MarketFeed) (int64, bool) { return u64(m.GetQuote().GetVttDiff()) }},
	{key: "prev_close_price", get: func(m *gencode.MarketFeed) (int64, bool) { return u32(m.GetEq().GetPc()) }},
	{key: "high_price", get: func(m *gencode.MarketFeed) (int64, bool) { return i64(m.GetDq().GetDh()) }},
	{key: "low_price", get: func(m *gencode.MarketFeed) (int64, bool) { return i64(m.GetDq().GetDl()) }},
	{key: "open_price", get: func(m *gencode.MarketFeed) (int64, bool) { return i64(m.GetDq().GetDo()) }},
}

// quoteKind returns the field table, cache type tag and output data type.
func quoteKind(isIndex bool) ([]quoteField, string, string) {
	if isIndex {
		return indexFields, "if", "index"
	}
	return scripFields, "sf", "scrips"
}

// newCache starts a cache entry with the instrument details of a snapshot.
func (p *protoStrategy) newCache(key string, feed *gencode.MarketFeed, kind string) map[string]interface{} {
	inst := feed.GetInstrument()
	multiplier, precision := int64(1), int64(0)
	if v, ok := u32(inst.GetMultiplier()); ok {
		multiplier = v
	}
	if v, ok := u32(inst.GetPrecision()); ok {
		precision = v
	}

	symbol := inst.GetSymbol()
	if userSym, ok := p.f.lookupSymbol(key); ok {
		symbol = userSym
	}

	return map[string]interface{}{
		"multiplier":     multiplier,
		"precision":      precision,
		"exchange":       inst.GetExchange(),
		"exchange_token": inst.GetExchangeToken(),
		"symbol":         symbol,
		"type":           kind,
	}
}

func (p *protoStrategy) snapshotQuote(key string, feed *gencode.MarketFeed, isIndex bool) {
	fields, kind, dataType := quoteKind(isIndex)
	cached := p.newCache(key, feed, kind)
	for _, fd := range fields {
		if v, ok := fd.get(feed); ok {
			cached[fd.key] = v
		}
	}
	p.f.resp[key] = cached
	p.f.responseOutput(cached, dataType)
}

func (p *protoStrategy) updateQuote(key string, feed *gencode.MarketFeed, isIndex bool) {
	cached, ok := p.f.resp[key]
	if !ok {
		return // no snapshot yet
	}
	fields, _, dataType := quoteKind(isIndex)

	tick := false
	for _, fd := range fields {
		v, ok := fd.get(feed)
		if !ok || (fd.nonZero && v == 0) {
			continue
		}
		if fd.always || cached[fd.key] != v {
			cached[fd.key] = v
			tick = true
		}
	}
	if tick {
		p.f.responseOutput(cached, dataType)
	}
}

// liteUpdate handles a lite-mode tick: only ltp changes.
func (p *protoStrategy) liteUpdate(key string, feed *gencode.MarketFeed, isIndex bool) {
	cached, ok := p.f.resp[key]
	if !ok {
		return
	}
	ltp, ok := i64(feed.GetQuote().GetLtp())
	if !ok || cached["ltp"] == ltp {
		return
	}
	cached["ltp"] = ltp

	_, _, dataType := quoteKind(isIndex)
	p.f.responseOutput(cached, dataType)
}

// fillDepth copies the top book levels into cached and reports whether any
// level field was present.
func fillDepth(cached map[string]interface{}, depth *gencode.Depth) bool {
	changed := false
	put := func(side string, levels []*gencode.MarketLevel) {
		for i, level := range levels {
			if i == depthLevels {
				break
			}
			n := strconv.Itoa(i + 1)
			if v, ok := i64(level.GetPrice()); ok {
				cached[side+"_price"+n] = v
				changed = true
			}
			if v, ok := u32(level.GetQty()); ok {
				cached[side+"_size"+n] = v
				changed = true
			}
			if v, ok := u32(level.GetNord()); ok {
				cached[side+"_order"+n] = v
				changed = true
			}
		}
	}
	put("bid", depth.GetBids())
	put("ask", depth.GetAsks())
	return changed
}

func (p *protoStrategy) snapshotDepth(key string, feed *gencode.MarketFeed) {
	cached := p.newCache(key, feed, "dp")
	fillDepth(cached, feed.GetDepth())
	p.depth[key] = cached
	p.f.responseOutput(cached, "depth")
}

func (p *protoStrategy) updateDepth(key string, feed *gencode.MarketFeed) {
	cached, ok := p.depth[key]
	if !ok {
		return // no snapshot yet
	}
	if fillDepth(cached, feed.GetDepth()) {
		p.f.responseOutput(cached, "depth")
	}
}
