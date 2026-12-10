use std::{fmt, str::FromStr};

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use sqlx::{
    Database, Decode, Encode, Sqlite, Type,
    encode::IsNull,
    error::BoxDynError,
    sqlite::{SqliteArgumentValue, SqliteTypeInfo, SqliteValueRef},
};

use crate::error::{AppError, AppResult};

/// Rails ActiveRecord SQLite `datetime(6)` timestamp wrapper.
///
/// Always encodes to UTC `"YYYY-MM-DD HH:MM:SS.ffffff"` (space separator, 6 microsecond digits,
/// no timezone suffix) so SQLite lexicographical comparisons (`WHERE expires_at > ?`) match
/// ActiveRecord rows 1:1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SqliteTimestamp(pub Timestamp);

impl SqliteTimestamp {
    pub fn now() -> Self {
        Self(Timestamp::now())
    }

    pub fn from_timestamp(ts: Timestamp) -> Self {
        Self(ts)
    }

    pub fn as_timestamp(self) -> Timestamp {
        self.0
    }

    pub fn add_seconds(self, secs: i64) -> Self {
        let fallback = if secs >= 0 {
            Timestamp::MAX
        } else {
            Timestamp::MIN
        };
        Self(
            self.0
                .checked_add(SignedDuration::from_secs(secs))
                .unwrap_or(fallback),
        )
    }

    pub fn add_hours(self, hours: i64) -> Self {
        self.add_seconds(hours.saturating_mul(3600))
    }

    /// Formats as `"YYYY-MM-DD HH:MM:SS.ffffff"` in UTC.
    pub fn format_sqlite(self) -> String {
        let zdt = self.0.to_zoned(jiff::tz::TimeZone::UTC);
        let dt = zdt.datetime();
        let micros = dt.subsec_nanosecond() / 1_000;
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:06}",
            dt.year(),
            dt.month(),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second(),
            micros
        )
    }

    /// Formats as `"%Y-%m-%d %H:%M UTC"` (used in admin/shared_files/show).
    pub fn format_human_utc(self) -> String {
        let zdt = self.0.to_zoned(jiff::tz::TimeZone::UTC);
        let dt = zdt.datetime();
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02} UTC",
            dt.year(),
            dt.month(),
            dt.day(),
            dt.hour(),
            dt.minute()
        )
    }

    /// Formats as `"%Y-%m-%dT%H:%M"` (used for `<input type="datetime-local">` defaults).
    pub fn format_datetime_local(self) -> String {
        let zdt = self.0.to_zoned(jiff::tz::TimeZone::UTC);
        let dt = zdt.datetime();
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}",
            dt.year(),
            dt.month(),
            dt.day(),
            dt.hour(),
            dt.minute()
        )
    }

    /// Parses Rails SQLite `"YYYY-MM-DD HH:MM:SS[.ffffff]"`, ISO-8601 `"YYYY-MM-DDTHH:MM:SS..."`,
    /// or HTML `<input type="datetime-local">` `"YYYY-MM-DDTHH:MM"`.
    pub fn parse_flexible(raw: &str) -> AppResult<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(AppError::Validation("empty timestamp string".to_owned()));
        }

        // Strip optional trailing " UTC" that some Ruby formatters emit
        let without_utc_word = trimmed.strip_suffix(" UTC").unwrap_or(trimmed);

        // Normalize space separator between date and time to 'T'
        let mut iso =
            if without_utc_word.len() >= 19 && without_utc_word.as_bytes().get(10) == Some(&b' ') {
                let mut s = String::with_capacity(without_utc_word.len() + 1);
                s.push_str(&without_utc_word[..10]);
                s.push('T');
                s.push_str(&without_utc_word[11..]);
                s
            } else {
                without_utc_word.to_owned()
            };

        // Handle HTML datetime-local without seconds: "YYYY-MM-DDTHH:MM" (len 16)
        if iso.len() == 16 && iso.as_bytes().get(10) == Some(&b'T') {
            iso.push_str(":00");
        }

        // Append 'Z' if no explicit timezone offset ('Z', 'z', '+', or '-' after 'T') is present
        let has_tz = if let Some(t_idx) = iso.find('T') {
            let time_part = &iso[t_idx + 1..];
            time_part.ends_with('Z')
                || time_part.ends_with('z')
                || time_part.contains('+')
                || time_part.contains('-')
        } else {
            false
        };
        if !has_tz {
            iso.push('Z');
        }

        let ts: Timestamp = iso
            .parse()
            .map_err(|e| AppError::Validation(format!("invalid timestamp '{raw}': {e}")))?;
        Ok(Self(ts))
    }
}

impl fmt::Display for SqliteTimestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_sqlite())
    }
}

impl FromStr for SqliteTimestamp {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_flexible(s)
    }
}

impl From<Timestamp> for SqliteTimestamp {
    fn from(ts: Timestamp) -> Self {
        Self(ts)
    }
}

impl From<SqliteTimestamp> for Timestamp {
    fn from(ts: SqliteTimestamp) -> Self {
        ts.0
    }
}

impl Type<Sqlite> for SqliteTimestamp {
    fn type_info() -> SqliteTypeInfo {
        <String as Type<Sqlite>>::type_info()
    }

    fn compatible(ty: &SqliteTypeInfo) -> bool {
        <String as Type<Sqlite>>::compatible(ty)
    }
}

impl<'q> Encode<'q, Sqlite> for SqliteTimestamp {
    fn encode_by_ref(
        &self,
        args: &mut Vec<SqliteArgumentValue<'q>>,
    ) -> Result<IsNull, BoxDynError> {
        let formatted = self.format_sqlite();
        <String as Encode<'q, Sqlite>>::encode(formatted, args)
    }
}

impl<'r> Decode<'r, Sqlite> for SqliteTimestamp {
    fn decode(value: SqliteValueRef<'r>) -> Result<Self, BoxDynError> {
        let raw = <&str as Decode<'r, Sqlite>>::decode(value)?;
        let parsed = Self::parse_flexible(raw)?;
        Ok(parsed)
    }
}

/// Helper so `SqliteTimestamp` works across generic `Database` bounds if needed.
impl SqliteTimestamp {
    pub fn db_type_name() -> &'static str
    where
        Self: Type<Sqlite>,
        Sqlite: Database,
    {
        "DATETIME"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_and_parses_rails_sqlite_microsecond_strings_and_iso8601() {
        let raw_rails = "2026-02-21 18:05:12.753339";
        let ts = SqliteTimestamp::parse_flexible(raw_rails).unwrap();
        assert_eq!(ts.format_sqlite(), raw_rails);
        assert_eq!(ts.format_human_utc(), "2026-02-21 18:05 UTC");
        assert_eq!(ts.format_datetime_local(), "2026-02-21T18:05");

        // Without fractional seconds
        let no_frac = SqliteTimestamp::parse_flexible("2026-02-21 18:05:12").unwrap();
        assert_eq!(no_frac.format_sqlite(), "2026-02-21 18:05:12.000000");

        // ISO-8601 with Z
        let iso = SqliteTimestamp::parse_flexible("2026-12-10T14:58:47.393Z").unwrap();
        assert_eq!(iso.format_sqlite(), "2026-12-10 14:58:47.393000");

        // HTML datetime-local input
        let dt_local = SqliteTimestamp::parse_flexible("2026-12-17T09:30").unwrap();
        assert_eq!(dt_local.format_sqlite(), "2026-12-17 09:30:00.000000");
    }

    #[test]
    fn add_seconds_saturates_at_timestamp_bounds_without_panicking() {
        let now = SqliteTimestamp::now();
        assert_eq!(now.add_seconds(i64::MAX).as_timestamp(), Timestamp::MAX);
        assert_eq!(now.add_seconds(i64::MIN).as_timestamp(), Timestamp::MIN);
        assert_eq!(now.add_hours(i64::MAX).as_timestamp(), Timestamp::MAX);
        assert_eq!(now.add_hours(i64::MIN).as_timestamp(), Timestamp::MIN);
    }
}
