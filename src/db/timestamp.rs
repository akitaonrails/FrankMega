use std::{fmt, str::FromStr};

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use sqlx::{
    Decode, Encode, Sqlite, Type,
    encode::IsNull,
    error::BoxDynError,
    sqlite::{SqliteArgumentsBuffer, SqliteTypeInfo, SqliteValueRef},
};

use crate::error::{AppError, AppResult};

/// SQLite `datetime(6)` UTC timestamp wrapper (`"YYYY-MM-DD HH:MM:SS.ffffff"`).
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

    pub fn format_sqlite(self) -> String {
        self.0.strftime("%Y-%m-%d %H:%M:%S%.6f").to_string()
    }

    /// Parses SQLite `"YYYY-MM-DD HH:MM:SS[.ffffff]"`, ISO-8601 `"YYYY-MM-DDTHH:MM:SS..."`,
    /// or HTML `<input type="datetime-local">` `"YYYY-MM-DDTHH:MM"` in UTC.
    pub fn parse_flexible(raw: &str) -> AppResult<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(AppError::Validation("empty timestamp string".to_owned()));
        }

        let without_utc = trimmed.strip_suffix(" UTC").unwrap_or(trimmed);
        let mut iso = if without_utc.len() >= 19 && without_utc.as_bytes().get(10) == Some(&b' ') {
            format!("{}T{}", &without_utc[..10], &without_utc[11..])
        } else {
            without_utc.to_owned()
        };

        if iso.len() == 16 && iso.as_bytes().get(10) == Some(&b'T') {
            iso.push_str(":00");
        }

        let has_tz = iso.find('T').is_some_and(|t_idx| {
            let time_part = &iso[t_idx + 1..];
            time_part.ends_with(['Z', 'z']) || time_part.contains(['+', '-'])
        });
        if !has_tz {
            iso.push('Z');
        }

        iso.parse::<Timestamp>()
            .map(Self)
            .map_err(|e| AppError::Validation(format!("invalid timestamp '{raw}': {e}")))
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

impl Type<Sqlite> for SqliteTimestamp {
    fn type_info() -> SqliteTypeInfo {
        <String as Type<Sqlite>>::type_info()
    }

    fn compatible(ty: &SqliteTypeInfo) -> bool {
        <String as Type<Sqlite>>::compatible(ty)
    }
}

impl<'q> Encode<'q, Sqlite> for SqliteTimestamp {
    fn encode_by_ref(&self, args: &mut SqliteArgumentsBuffer) -> Result<IsNull, BoxDynError> {
        <String as Encode<'q, Sqlite>>::encode(self.format_sqlite(), args)
    }
}

impl<'r> Decode<'r, Sqlite> for SqliteTimestamp {
    fn decode(value: SqliteValueRef<'r>) -> Result<Self, BoxDynError> {
        let raw = <&str as Decode<'r, Sqlite>>::decode(value)?;
        Ok(Self::parse_flexible(raw)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn parses_formats_and_round_trips_through_sqlite() {
        let ts = SqliteTimestamp::parse_flexible("2026-02-21 18:05:12.753339").unwrap();
        assert_eq!(ts.format_sqlite(), "2026-02-21 18:05:12.753339");
        assert_eq!(
            SqliteTimestamp::parse_flexible("2026-12-17T09:30")
                .unwrap()
                .format_sqlite(),
            "2026-12-17 09:30:00.000000"
        );
        assert!(SqliteTimestamp::parse_flexible("garbage").is_err());
        assert_eq!(ts.add_seconds(i64::MAX).as_timestamp(), Timestamp::MAX);

        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let (back,): (SqliteTimestamp,) = sqlx::query_as("SELECT ?1")
            .bind(ts)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(back, ts);
    }
}
