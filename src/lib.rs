//! Zero-copy reader for Nasdaq TotalView-ITCH 5.0.
//!
//! A [`Raw`] is a validated view over one message's bytes. Field accessors
//! read straight out of that slice; nothing is decoded until asked for.
//! Layouts follow the April 28, 2023 revision of the specification.
//!
//! All integers are big-endian. Timestamps are nanoseconds since midnight
//! (6 bytes). Prices are fixed-point with 4 implied decimals (`Price(4)`,
//! 4 bytes) unless noted as `Price(8)` (8 bytes, 8 decimals).

use core::fmt;

/// Fixed byte length of each message type, keyed by its ASCII type code.
/// `None` for codes the spec does not define.
#[inline]
pub const fn message_len(ty: u8) -> Option<usize> {
    Some(match ty {
        b'S' => 12, // System Event
        b'R' => 39, // Stock Directory
        b'H' => 25, // Stock Trading Action
        b'Y' => 20, // Reg SHO Restriction
        b'L' => 26, // Market Participant Position
        b'V' => 35, // MWCB Decline Level
        b'W' => 12, // MWCB Status
        b'K' => 28, // IPO Quoting Period Update
        b'J' => 35, // LULD Auction Collar
        b'h' => 21, // Operational Halt
        b'A' => 36, // Add Order
        b'F' => 40, // Add Order with MPID
        b'E' => 31, // Order Executed
        b'C' => 36, // Order Executed With Price
        b'X' => 23, // Order Cancel
        b'D' => 19, // Order Delete
        b'U' => 35, // Order Replace
        b'P' => 44, // Trade (Non-Cross)
        b'Q' => 40, // Cross Trade
        b'B' => 19, // Broken Trade
        b'I' => 50, // Net Order Imbalance Indicator
        b'N' => 20, // Retail Price Improvement Indicator
        b'O' => 48, // Direct Listing with Capital Raise
        _ => return None,
    })
}

/// Largest message the spec defines, in bytes.
pub const MAX_MESSAGE_LEN: usize = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Zero bytes where a message was expected.
    Empty,
    /// First byte is not a message type the spec defines.
    UnknownType(u8),
    /// Fewer bytes than the message type requires.
    Truncated { ty: u8, need: usize, have: usize },
    /// A file frame's length prefix disagrees with the spec length for the type.
    LengthMismatch {
        ty: u8,
        framed: usize,
        expected: usize,
    },
    /// A file frame runs past the end of the buffer.
    TruncatedFrame { at: usize },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Error::Empty => write!(f, "empty message"),
            Error::UnknownType(t) => write!(f, "unknown message type {:?}", t as char),
            Error::Truncated { ty, need, have } => write!(
                f,
                "message {:?} needs {need} bytes, have {have}",
                ty as char
            ),
            Error::LengthMismatch {
                ty,
                framed,
                expected,
            } => write!(
                f,
                "frame says {framed} bytes but message {:?} is {expected}",
                ty as char
            ),
            Error::TruncatedFrame { at } => write!(f, "truncated frame at byte {at}"),
        }
    }
}

impl std::error::Error for Error {}

// ---------------------------------------------------------------------------
// Field readers
// ---------------------------------------------------------------------------

#[inline(always)]
fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_be_bytes([b[o], b[o + 1]])
}

#[inline(always)]
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

#[inline(always)]
fn u48_at(b: &[u8], o: usize) -> u64 {
    u64::from_be_bytes([0, 0, b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 4], b[o + 5]])
}

#[inline(always)]
fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_be_bytes([
        b[o],
        b[o + 1],
        b[o + 2],
        b[o + 3],
        b[o + 4],
        b[o + 5],
        b[o + 6],
        b[o + 7],
    ])
}

/// Alpha fields are ASCII, left-justified, space-padded. Returns the field
/// with trailing spaces removed.
#[inline(always)]
fn str_at(b: &[u8], o: usize, n: usize) -> &str {
    let raw = &b[o..o + n];
    let end = raw.iter().rposition(|&c| c != b' ').map_or(0, |i| i + 1);
    core::str::from_utf8(&raw[..end]).unwrap_or("")
}

macro_rules! field_ty {
    (alpha) => { u8 };
    (u16) => { u16 };
    (u32) => { u32 };
    (u48) => { u64 };
    (u64) => { u64 };
    (price4) => { u32 };
    (price8) => { u64 };
    (str2) => { &'a str };
    (str4) => { &'a str };
    (str8) => { &'a str };
}

macro_rules! field_read {
    (alpha, $b:expr, $o:expr) => {
        $b[$o]
    };
    (u16, $b:expr, $o:expr) => {
        u16_at($b, $o)
    };
    (u32, $b:expr, $o:expr) => {
        u32_at($b, $o)
    };
    (u48, $b:expr, $o:expr) => {
        u48_at($b, $o)
    };
    (u64, $b:expr, $o:expr) => {
        u64_at($b, $o)
    };
    (price4, $b:expr, $o:expr) => {
        u32_at($b, $o)
    };
    (price8, $b:expr, $o:expr) => {
        u64_at($b, $o)
    };
    (str2, $b:expr, $o:expr) => {
        str_at($b, $o, 2)
    };
    (str4, $b:expr, $o:expr) => {
        str_at($b, $o, 4)
    };
    (str8, $b:expr, $o:expr) => {
        str_at($b, $o, 8)
    };
}

macro_rules! field_dbg {
    (alpha, $v:expr) => {
        &($v as char)
    };
    (price4, $v:expr) => {
        &Price4($v)
    };
    (price8, $v:expr) => {
        &Price8($v)
    };
    ($k:ident, $v:expr) => {
        &$v
    };
}

/// Defines a message body wrapper with one lazy accessor per field.
macro_rules! message {
    (
        $(#[$m:meta])*
        $name:ident {
            $( $(#[$fm:meta])* $field:ident : $kind:ident @ $off:expr ),* $(,)?
        }
    ) => {
        $(#[$m])*
        #[derive(Clone, Copy)]
        pub struct $name<'a>(&'a [u8]);

        impl<'a> $name<'a> {
            $(
                $(#[$fm])*
                #[inline]
                pub fn $field(&self) -> field_ty!($kind) {
                    field_read!($kind, self.0, $off)
                }
            )*
        }

        impl fmt::Debug for $name<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name))
                    $( .field(stringify!($field), field_dbg!($kind, self.$field())) )*
                    .finish()
            }
        }
    };
}

/// A `Price(4)` value: integer with four implied decimal places.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Price4(pub u32);

impl Price4 {
    pub fn to_f64(self) -> f64 {
        self.0 as f64 / 10_000.0
    }
}

impl fmt::Display for Price4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{:04}", self.0 / 10_000, self.0 % 10_000)
    }
}

impl fmt::Debug for Price4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// A `Price(8)` value: integer with eight implied decimal places.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Price8(pub u64);

impl fmt::Display for Price8 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{:08}", self.0 / 100_000_000, self.0 % 100_000_000)
    }
}

impl fmt::Debug for Price8 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

// ---------------------------------------------------------------------------
// Message bodies (offsets are from the start of the message, type byte at 0)
// ---------------------------------------------------------------------------

message! {
    /// `S` — market or feed handler event. Codes: O start of messages,
    /// S start of system hours, Q start of market hours, M end of market
    /// hours, E end of system hours, C end of messages.
    SystemEvent { event_code: alpha @ 11 }
}

message! {
    /// `R` — one per active symbol at the start of the day. Assigns the
    /// day's locate code to the symbol.
    StockDirectory {
        stock: str8 @ 11,
        market_category: alpha @ 19,
        financial_status: alpha @ 20,
        round_lot_size: u32 @ 21,
        round_lots_only: alpha @ 25,
        issue_classification: alpha @ 26,
        issue_sub_type: str2 @ 27,
        authenticity: alpha @ 29,
        short_sale_threshold: alpha @ 30,
        ipo_flag: alpha @ 31,
        luld_reference_price_tier: alpha @ 32,
        etp_flag: alpha @ 33,
        etp_leverage_factor: u32 @ 34,
        inverse_indicator: alpha @ 38,
    }
}

message! {
    /// `H` — trading state: H halted, P paused, Q quotation only, T trading.
    TradingAction {
        stock: str8 @ 11,
        trading_state: alpha @ 19,
        reserved: alpha @ 20,
        reason: str4 @ 21,
    }
}

message! {
    /// `Y` — Reg SHO short sale price test status: 0 none, 1 in effect
    /// (intraday drop), 2 remains in effect.
    RegSho { stock: str8 @ 11, action: alpha @ 19 }
}

message! {
    /// `L` — market maker registration status in a symbol.
    MarketParticipantPosition {
        mpid: str4 @ 11,
        stock: str8 @ 15,
        primary_market_maker: alpha @ 23,
        market_maker_mode: alpha @ 24,
        market_participant_state: alpha @ 25,
    }
}

message! {
    /// `V` — the day's market-wide circuit breaker levels.
    MwcbDeclineLevel {
        level1: price8 @ 11,
        level2: price8 @ 19,
        level3: price8 @ 27,
    }
}

message! {
    /// `W` — a market-wide circuit breaker level was breached.
    MwcbStatus { breached_level: alpha @ 11 }
}

message! {
    /// `K` — anticipated IPO quotation release.
    IpoQuotingPeriodUpdate {
        stock: str8 @ 11,
        /// Seconds since midnight; 0 if cancelled/postponed.
        release_time: u32 @ 19,
        /// A anticipated, C cancelled/postponed.
        release_qualifier: alpha @ 23,
        ipo_price: price4 @ 24,
    }
}

message! {
    /// `J` — auction collar for reopening after a LULD pause.
    LuldAuctionCollar {
        stock: str8 @ 11,
        reference_price: price4 @ 19,
        upper_price: price4 @ 23,
        lower_price: price4 @ 27,
        extension: u32 @ 31,
    }
}

message! {
    /// `h` — halt specific to one Nasdaq market centre (Q, B or X).
    OperationalHalt {
        stock: str8 @ 11,
        market_code: alpha @ 19,
        /// H halted, T resumed.
        action: alpha @ 20,
    }
}

message! {
    /// `A` and `F` — a new displayable order. `F` carries an MPID at
    /// offset 36; see [`AddOrder::mpid`].
    AddOrder {
        order_ref: u64 @ 11,
        /// B buy, S sell.
        side: alpha @ 19,
        shares: u32 @ 20,
        stock: str8 @ 24,
        price: price4 @ 32,
    }
}

impl<'a> AddOrder<'a> {
    /// Market participant attribution. `Some` only for `F` messages.
    #[inline]
    pub fn mpid(&self) -> Option<&'a str> {
        (self.0.len() >= 40).then(|| str_at(self.0, 36, 4))
    }
}

message! {
    /// `E` — part or all of a resting order executed at its display price.
    OrderExecuted {
        order_ref: u64 @ 11,
        shares: u32 @ 19,
        match_number: u64 @ 23,
    }
}

message! {
    /// `C` — execution at a price other than the display price.
    OrderExecutedWithPrice {
        order_ref: u64 @ 11,
        shares: u32 @ 19,
        match_number: u64 @ 23,
        /// Y printable, N non-printable (will be in a later bulk print).
        printable: alpha @ 31,
        price: price4 @ 32,
    }
}

message! {
    /// `X` — partial cancel; the order stays on the book.
    OrderCancel { order_ref: u64 @ 11, shares: u32 @ 19 }
}

message! {
    /// `D` — the order is removed from the book.
    OrderDelete { order_ref: u64 @ 11 }
}

message! {
    /// `U` — cancel/replace. Side, symbol and MPID carry over from the
    /// original add; the order loses its queue position.
    OrderReplace {
        old_order_ref: u64 @ 11,
        new_order_ref: u64 @ 19,
        shares: u32 @ 27,
        price: price4 @ 31,
    }
}

message! {
    /// `P` — match of a non-displayable order. Does not affect the book.
    Trade {
        /// Always zero since December 2010.
        order_ref: u64 @ 11,
        /// Always B since July 2014.
        side: alpha @ 19,
        shares: u32 @ 20,
        stock: str8 @ 24,
        price: price4 @ 32,
        match_number: u64 @ 36,
    }
}

message! {
    /// `Q` — bulk print for an opening, closing, IPO or halt cross.
    CrossTrade {
        shares: u64 @ 11,
        stock: str8 @ 19,
        price: price4 @ 27,
        match_number: u64 @ 31,
        /// O opening, C closing, H IPO/halt.
        cross_type: alpha @ 39,
    }
}

message! {
    /// `B` — a previously reported execution was broken.
    BrokenTrade { match_number: u64 @ 11 }
}

message! {
    /// `I` — net order imbalance indicator ahead of a cross.
    Noii {
        paired_shares: u64 @ 11,
        imbalance_shares: u64 @ 19,
        /// B buy, S sell, N none, O insufficient orders, P paused.
        imbalance_direction: alpha @ 27,
        stock: str8 @ 28,
        far_price: price4 @ 36,
        near_price: price4 @ 40,
        reference_price: price4 @ 44,
        /// O opening, C closing, H IPO/halt, A extended trading close.
        cross_type: alpha @ 48,
        price_variation: alpha @ 49,
    }
}

message! {
    /// `N` — retail price improvement interest. Programme ceased 2014-12-31.
    Rpii { stock: str8 @ 11, interest_flag: alpha @ 19 }
}

message! {
    /// `O` — direct listing with capital raise price discovery.
    DirectListingCapitalRaise {
        stock: str8 @ 11,
        open_eligibility: alpha @ 19,
        min_price: price4 @ 20,
        max_price: price4 @ 24,
        near_execution_price: price4 @ 28,
        near_execution_time: u64 @ 32,
        lower_collar: price4 @ 40,
        upper_collar: price4 @ 44,
    }
}

/// A decoded message body. Variants borrow the underlying bytes.
#[derive(Debug, Clone, Copy)]
pub enum Body<'a> {
    SystemEvent(SystemEvent<'a>),
    StockDirectory(StockDirectory<'a>),
    TradingAction(TradingAction<'a>),
    RegSho(RegSho<'a>),
    MarketParticipantPosition(MarketParticipantPosition<'a>),
    MwcbDeclineLevel(MwcbDeclineLevel<'a>),
    MwcbStatus(MwcbStatus<'a>),
    IpoQuotingPeriodUpdate(IpoQuotingPeriodUpdate<'a>),
    LuldAuctionCollar(LuldAuctionCollar<'a>),
    OperationalHalt(OperationalHalt<'a>),
    AddOrder(AddOrder<'a>),
    OrderExecuted(OrderExecuted<'a>),
    OrderExecutedWithPrice(OrderExecutedWithPrice<'a>),
    OrderCancel(OrderCancel<'a>),
    OrderDelete(OrderDelete<'a>),
    OrderReplace(OrderReplace<'a>),
    Trade(Trade<'a>),
    CrossTrade(CrossTrade<'a>),
    BrokenTrade(BrokenTrade<'a>),
    Noii(Noii<'a>),
    Rpii(Rpii<'a>),
    DirectListingCapitalRaise(DirectListingCapitalRaise<'a>),
}

// ---------------------------------------------------------------------------
// Raw message
// ---------------------------------------------------------------------------

/// One validated message: the type is known and the slice is exactly the
/// spec length for that type.
#[derive(Clone, Copy)]
pub struct Raw<'a> {
    bytes: &'a [u8],
}

impl<'a> Raw<'a> {
    /// Validates the type byte and length. `bytes` may extend past the end
    /// of the message; the view is trimmed to the spec length.
    #[inline]
    pub fn new(bytes: &'a [u8]) -> Result<Self, Error> {
        let ty = *bytes.first().ok_or(Error::Empty)?;
        let len = message_len(ty).ok_or(Error::UnknownType(ty))?;
        if bytes.len() < len {
            return Err(Error::Truncated {
                ty,
                need: len,
                have: bytes.len(),
            });
        }
        Ok(Raw {
            bytes: &bytes[..len],
        })
    }

    #[inline]
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    #[inline]
    pub fn msg_type(&self) -> u8 {
        self.bytes[0]
    }

    /// Day-unique integer identifying the instrument. 0 for messages that
    /// are not stock-specific.
    #[inline]
    pub fn locate(&self) -> u16 {
        u16_at(self.bytes, 1)
    }

    #[inline]
    pub fn tracking(&self) -> u16 {
        u16_at(self.bytes, 3)
    }

    /// Nanoseconds since midnight (Eastern time).
    #[inline]
    pub fn timestamp(&self) -> u64 {
        u48_at(self.bytes, 5)
    }

    /// True for the types that change the displayed book:
    /// A, F, E, C, X, D, U.
    #[inline]
    pub fn affects_book(&self) -> bool {
        matches!(
            self.msg_type(),
            b'A' | b'F' | b'E' | b'C' | b'X' | b'D' | b'U'
        )
    }

    #[inline]
    pub fn body(&self) -> Body<'a> {
        let b = self.bytes;
        match b[0] {
            b'S' => Body::SystemEvent(SystemEvent(b)),
            b'R' => Body::StockDirectory(StockDirectory(b)),
            b'H' => Body::TradingAction(TradingAction(b)),
            b'Y' => Body::RegSho(RegSho(b)),
            b'L' => Body::MarketParticipantPosition(MarketParticipantPosition(b)),
            b'V' => Body::MwcbDeclineLevel(MwcbDeclineLevel(b)),
            b'W' => Body::MwcbStatus(MwcbStatus(b)),
            b'K' => Body::IpoQuotingPeriodUpdate(IpoQuotingPeriodUpdate(b)),
            b'J' => Body::LuldAuctionCollar(LuldAuctionCollar(b)),
            b'h' => Body::OperationalHalt(OperationalHalt(b)),
            b'A' | b'F' => Body::AddOrder(AddOrder(b)),
            b'E' => Body::OrderExecuted(OrderExecuted(b)),
            b'C' => Body::OrderExecutedWithPrice(OrderExecutedWithPrice(b)),
            b'X' => Body::OrderCancel(OrderCancel(b)),
            b'D' => Body::OrderDelete(OrderDelete(b)),
            b'U' => Body::OrderReplace(OrderReplace(b)),
            b'P' => Body::Trade(Trade(b)),
            b'Q' => Body::CrossTrade(CrossTrade(b)),
            b'B' => Body::BrokenTrade(BrokenTrade(b)),
            b'I' => Body::Noii(Noii(b)),
            b'N' => Body::Rpii(Rpii(b)),
            b'O' => Body::DirectListingCapitalRaise(DirectListingCapitalRaise(b)),
            // `new` rejects anything else.
            _ => unreachable!("Raw holds a validated message type"),
        }
    }
}

impl fmt::Debug for Raw<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Raw")
            .field("type", &(self.msg_type() as char))
            .field("locate", &self.locate())
            .field("tracking", &self.tracking())
            .field("timestamp", &Timestamp(self.timestamp()))
            .field("body", &self.body())
            .finish()
    }
}

// ---------------------------------------------------------------------------
// File framing
// ---------------------------------------------------------------------------

/// Iterator over Nasdaq's historical `NASDAQ_ITCH50` file framing: each
/// message is preceded by a 2-byte big-endian length. A zero length ends
/// the stream.
///
/// Framing errors are yielded, not swallowed; the iterator then stops.
/// Unknown-type errors are yielded and the iterator continues with the
/// next frame, since framing does not depend on the type.
pub struct FileIter<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> FileIter<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        FileIter { buf, pos: 0 }
    }

    /// Byte offset of the next frame.
    #[inline]
    pub fn position(&self) -> usize {
        self.pos
    }

    /// Byte offset of the start of the frame most recently yielded, or
    /// `None` before the first call to `next`.
    pub fn with_offsets(self) -> FrameOffsets<'a> {
        FrameOffsets { inner: self }
    }
}

impl<'a> Iterator for FileIter<'a> {
    type Item = Result<Raw<'a>, Error>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let buf = self.buf;
        let pos = self.pos;
        if pos >= buf.len() {
            return None;
        }
        if pos + 2 > buf.len() {
            self.pos = buf.len();
            return Some(Err(Error::TruncatedFrame { at: pos }));
        }
        let len = u16_at(buf, pos) as usize;
        if len == 0 {
            self.pos = buf.len();
            return None;
        }
        let start = pos + 2;
        let end = start + len;
        if end > buf.len() {
            self.pos = buf.len();
            return Some(Err(Error::TruncatedFrame { at: pos }));
        }
        self.pos = end;
        Some(match Raw::new(&buf[start..end]) {
            Ok(raw) if raw.bytes.len() == len => Ok(raw),
            Ok(raw) => Err(Error::LengthMismatch {
                ty: raw.msg_type(),
                framed: len,
                expected: raw.bytes.len(),
            }),
            Err(e) => Err(e),
        })
    }
}

/// Finds the first frame boundary at or after `from` in a framed file, so
/// that independent workers can parse disjoint byte ranges in parallel.
///
/// A candidate is accepted only if `confirm` consecutive frames from it
/// chain validly (each length prefix equals the spec length of the type
/// byte that follows it), or the chain reaches a clean end of stream
/// first. With `confirm` around 64 the chance of a false boundary in real
/// data is negligible: each step has roughly a 1 in 700,000 chance of
/// passing by accident.
///
/// Offset 0 is always a boundary. Returns `None` if no boundary exists at
/// or after `from`.
pub fn sync_point(buf: &[u8], from: usize, confirm: usize) -> Option<usize> {
    if from == 0 {
        return Some(0);
    }
    let n = buf.len();
    'candidate: for p in from..n {
        let mut q = p;
        for _ in 0..confirm {
            if q == n {
                break; // chain reached a clean end of stream
            }
            if q + 2 > n {
                continue 'candidate; // partial length prefix
            }
            let len = u16_at(buf, q) as usize;
            if len == 0 {
                // Zero bytes are common inside bodies; a zero length only
                // counts as the end-of-stream marker in the final two bytes.
                if q + 2 == n {
                    break;
                }
                continue 'candidate;
            }
            if q + 2 >= n || message_len(buf[q + 2]) != Some(len) {
                continue 'candidate;
            }
            q += 2 + len;
            if q > n {
                continue 'candidate; // chain overruns the buffer
            }
        }
        return Some(p);
    }
    None
}

/// [`FileIter`] that also yields the byte offset of each message (the
/// offset of the type byte, not the length prefix).
pub struct FrameOffsets<'a> {
    inner: FileIter<'a>,
}

impl<'a> Iterator for FrameOffsets<'a> {
    type Item = (usize, Result<Raw<'a>, Error>);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let start = self.inner.pos + 2;
        self.inner.next().map(|r| (start, r))
    }
}

// ---------------------------------------------------------------------------
// Timestamps
// ---------------------------------------------------------------------------

/// Nanoseconds since midnight, with `HH:MM:SS.nnnnnnnnn` formatting.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(pub u64);

impl Timestamp {
    /// Parses `HH:MM:SS`, optionally followed by `.` and 1–9 fractional
    /// digits.
    pub fn parse(s: &str) -> Option<Self> {
        let (hms, frac) = match s.split_once('.') {
            Some((a, b)) => (a, Some(b)),
            None => (s, None),
        };
        let mut parts = hms.split(':');
        let h: u64 = parts.next()?.parse().ok()?;
        let m: u64 = parts.next()?.parse().ok()?;
        let sec: u64 = parts.next()?.parse().ok()?;
        if parts.next().is_some() || h > 23 || m > 59 || sec > 59 {
            return None;
        }
        let mut ns = 0u64;
        if let Some(f) = frac {
            if f.is_empty() || f.len() > 9 || !f.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            ns = f.parse::<u64>().ok()? * 10u64.pow(9 - f.len() as u32);
        }
        Some(Timestamp(((h * 60 + m) * 60 + sec) * 1_000_000_000 + ns))
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ns = self.0;
        let s = ns / 1_000_000_000;
        write!(
            f,
            "{:02}:{:02}:{:02}.{:09}",
            s / 3600,
            (s / 60) % 60,
            s % 60,
            ns % 1_000_000_000
        )
    }
}

impl fmt::Debug for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

// ---------------------------------------------------------------------------
// Test helpers: build messages
// ---------------------------------------------------------------------------

/// Builders for synthetic messages. Intended for tests and fixtures.
pub mod build {
    use super::message_len;

    fn header(ty: u8, locate: u16, timestamp: u64) -> Vec<u8> {
        let mut v = vec![0u8; message_len(ty).expect("known type")];
        v[0] = ty;
        v[1..3].copy_from_slice(&locate.to_be_bytes());
        v[5..11].copy_from_slice(&timestamp.to_be_bytes()[2..]);
        v
    }

    fn put_str(v: &mut [u8], off: usize, s: &str, n: usize) {
        let dst = &mut v[off..off + n];
        dst.fill(b' ');
        let len = s.len().min(n);
        dst[..len].copy_from_slice(&s.as_bytes()[..len]);
    }

    pub fn stock_directory(locate: u16, ts: u64, stock: &str) -> Vec<u8> {
        let mut v = header(b'R', locate, ts);
        put_str(&mut v, 11, stock, 8);
        v[19] = b'Q';
        v[20] = b'N';
        v[21..25].copy_from_slice(&100u32.to_be_bytes());
        v
    }

    pub fn add_order(
        locate: u16,
        ts: u64,
        order_ref: u64,
        side: u8,
        shares: u32,
        stock: &str,
        price: u32,
    ) -> Vec<u8> {
        let mut v = header(b'A', locate, ts);
        v[11..19].copy_from_slice(&order_ref.to_be_bytes());
        v[19] = side;
        v[20..24].copy_from_slice(&shares.to_be_bytes());
        put_str(&mut v, 24, stock, 8);
        v[32..36].copy_from_slice(&price.to_be_bytes());
        v
    }

    pub fn order_executed(locate: u16, ts: u64, order_ref: u64, shares: u32) -> Vec<u8> {
        let mut v = header(b'E', locate, ts);
        v[11..19].copy_from_slice(&order_ref.to_be_bytes());
        v[19..23].copy_from_slice(&shares.to_be_bytes());
        v
    }

    pub fn order_executed_with_price(
        locate: u16,
        ts: u64,
        order_ref: u64,
        shares: u32,
        price: u32,
    ) -> Vec<u8> {
        let mut v = header(b'C', locate, ts);
        v[11..19].copy_from_slice(&order_ref.to_be_bytes());
        v[19..23].copy_from_slice(&shares.to_be_bytes());
        v[31] = b'Y';
        v[32..36].copy_from_slice(&price.to_be_bytes());
        v
    }

    pub fn order_cancel(locate: u16, ts: u64, order_ref: u64, shares: u32) -> Vec<u8> {
        let mut v = header(b'X', locate, ts);
        v[11..19].copy_from_slice(&order_ref.to_be_bytes());
        v[19..23].copy_from_slice(&shares.to_be_bytes());
        v
    }

    pub fn order_delete(locate: u16, ts: u64, order_ref: u64) -> Vec<u8> {
        let mut v = header(b'D', locate, ts);
        v[11..19].copy_from_slice(&order_ref.to_be_bytes());
        v
    }

    pub fn order_replace(
        locate: u16,
        ts: u64,
        old_ref: u64,
        new_ref: u64,
        shares: u32,
        price: u32,
    ) -> Vec<u8> {
        let mut v = header(b'U', locate, ts);
        v[11..19].copy_from_slice(&old_ref.to_be_bytes());
        v[19..27].copy_from_slice(&new_ref.to_be_bytes());
        v[27..31].copy_from_slice(&shares.to_be_bytes());
        v[31..35].copy_from_slice(&price.to_be_bytes());
        v
    }

    /// Wraps messages in the historical-file framing (2-byte BE length).
    pub fn frame(messages: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for m in messages {
            out.extend_from_slice(&(m.len() as u16).to_be_bytes());
            out.extend_from_slice(m);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Random bytes and random mutations of valid messages must never
    /// panic: every byte of a message is read through bounds-checked
    /// accessors and every frame is validated before use.
    #[test]
    fn never_panics_on_garbage() {
        let mut x: u64 = 0x1234_5678_9ABC_DEF1;
        let mut rnd = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let mut msgs = Vec::new();
        for i in 0..200u64 {
            msgs.push(build::add_order(
                1,
                i * 1000,
                i + 1,
                b'B',
                100,
                "AAPL",
                1_000_000,
            ));
            msgs.push(build::order_executed(1, i * 1000 + 1, i + 1, 10));
            msgs.push(build::order_delete(1, i * 1000 + 2, i + 1));
        }
        let good = build::frame(&msgs);
        for trial in 0..2000 {
            let buf: Vec<u8> = if trial % 2 == 0 {
                (0..(rnd() % 4000) as usize).map(|_| rnd() as u8).collect()
            } else {
                let mut b = good.clone();
                for _ in 0..1 + rnd() % 8 {
                    let at = (rnd() as usize) % b.len();
                    b[at] = rnd() as u8;
                }
                let cut = (rnd() as usize) % (b.len() + 1);
                b.truncate(cut);
                b
            };
            let mut n = 0usize;
            for r in FileIter::new(&buf) {
                if let Ok(raw) = r {
                    let _ = (
                        raw.msg_type(),
                        raw.locate(),
                        raw.timestamp(),
                        raw.affects_book(),
                    );
                    let _ = format!("{:?}", raw.body());
                }
                n += 1;
                if n > 100_000 {
                    break;
                }
            }
            let _ = sync_point(&buf, (rnd() as usize) % (buf.len() + 1), 64);
        }
    }

    #[test]
    fn every_type_has_a_length_and_round_trips_through_body() {
        for ty in b"SRHYLVWKJhAFECXDUPQBINO" {
            let len = message_len(*ty).unwrap();
            let mut bytes = vec![b' '; len];
            bytes[0] = *ty;
            let raw = Raw::new(&bytes).unwrap();
            assert_eq!(raw.bytes().len(), len);
            let _ = format!("{:?}", raw); // exercises every accessor
        }
        assert_eq!(message_len(b'Z'), None);
    }

    #[test]
    fn add_order_fields() {
        let ts = 10 * 3600 * 1_000_000_000 + 123;
        let m = build::add_order(42, ts, 999, b'B', 300, "AAPL", 1_234_500);
        let raw = Raw::new(&m).unwrap();
        assert_eq!(raw.locate(), 42);
        assert_eq!(raw.timestamp(), ts);
        assert!(raw.affects_book());
        match raw.body() {
            Body::AddOrder(a) => {
                assert_eq!(a.order_ref(), 999);
                assert_eq!(a.side(), b'B');
                assert_eq!(a.shares(), 300);
                assert_eq!(a.stock(), "AAPL");
                assert_eq!(Price4(a.price()).to_string(), "123.4500");
                assert_eq!(a.mpid(), None);
            }
            other => panic!("wrong body: {other:?}"),
        }
    }

    #[test]
    fn mpid_only_on_f() {
        let mut m = build::add_order(1, 0, 1, b'S', 1, "X", 1);
        m[0] = b'F';
        m.extend_from_slice(b"NSDQ");
        let raw = Raw::new(&m).unwrap();
        match raw.body() {
            Body::AddOrder(a) => assert_eq!(a.mpid(), Some("NSDQ")),
            _ => unreachable!(),
        }
    }

    #[test]
    fn framing_iterates_and_reports_offsets() {
        let msgs = vec![
            build::stock_directory(1, 0, "AAPL"),
            build::add_order(1, 5, 7, b'B', 100, "AAPL", 10_000),
            build::order_delete(1, 6, 7),
        ];
        let file = build::frame(&msgs);
        let got: Vec<_> = FileIter::new(&file).with_offsets().collect();
        assert_eq!(got.len(), 3);
        assert_eq!(got[0].0, 2);
        assert_eq!(got[1].0, 2 + 39 + 2);
        assert_eq!(got[2].1.as_ref().unwrap().msg_type(), b'D');
    }

    #[test]
    fn framing_errors() {
        let mut file = build::frame(&[build::order_delete(1, 0, 1)]);
        file.truncate(file.len() - 1);
        let got: Vec<_> = FileIter::new(&file).collect();
        assert_eq!(got.len(), 1);
        assert!(matches!(got[0], Err(Error::TruncatedFrame { at: 0 })));

        let bad = [0u8, 3, b'Z', 0, 0];
        let got: Vec<_> = FileIter::new(&bad).collect();
        assert_eq!(got.len(), 1);
        assert!(matches!(got[0], Err(Error::UnknownType(b'Z'))));

        let mismatch = build::frame(&[vec![b'D'; 20]]);
        let got: Vec<_> = FileIter::new(&mismatch).collect();
        assert!(matches!(
            got[0],
            Err(Error::LengthMismatch {
                ty: b'D',
                framed: 20,
                expected: 19
            })
        ));
    }

    #[test]
    fn sync_point_finds_true_boundaries() {
        // Frame bodies deliberately contain bytes that look like plausible
        // length prefixes followed by valid type codes.
        let mut msgs = Vec::new();
        for i in 0..200u64 {
            let mut m = build::add_order(1, i, i, b'B', 100, "AAPL", 10_000);
            m[11..13].copy_from_slice(&[0, 19]); // "D" frame length ...
            m[13] = b'D'; // ... followed by a D type byte, inside the body
            msgs.push(m);
            msgs.push(build::order_delete(1, i, i));
        }
        let file = build::frame(&msgs);
        let boundaries: Vec<usize> = FileIter::new(&file)
            .with_offsets()
            .map(|(off, _)| off - 2)
            .collect();
        for from in (0..file.len()).step_by(7) {
            // No boundary at or after a point inside the final message.
            let got = sync_point(&file, from, 64).unwrap_or(file.len());
            let expect = *boundaries
                .iter()
                .find(|&&b| b >= from)
                .unwrap_or(&file.len());
            assert_eq!(got, expect, "from {from}");
        }
        assert_eq!(sync_point(&file, 0, 64), Some(0));
    }

    #[test]
    fn timestamp_parse_and_display() {
        let t = Timestamp::parse("10:31:07.123456").unwrap();
        assert_eq!(t.0, ((10 * 60 + 31) * 60 + 7) * 1_000_000_000 + 123_456_000);
        assert_eq!(t.to_string(), "10:31:07.123456000");
        assert_eq!(
            Timestamp::parse("09:30:00").unwrap().to_string(),
            "09:30:00.000000000"
        );
        assert_eq!(Timestamp::parse("24:00:00"), None);
        assert_eq!(Timestamp::parse("1:2"), None);
        assert_eq!(Timestamp::parse("1:2:3.1234567890"), None);
    }

    #[test]
    fn alpha_fields_trim_padding() {
        let m = build::stock_directory(3, 0, "MSFT");
        match Raw::new(&m).unwrap().body() {
            Body::StockDirectory(d) => {
                assert_eq!(d.stock(), "MSFT");
                assert_eq!(d.round_lot_size(), 100);
                assert_eq!(d.market_category(), b'Q');
            }
            _ => unreachable!(),
        }
    }
}
