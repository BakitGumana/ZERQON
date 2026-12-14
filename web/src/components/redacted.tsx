import { useState } from "react";

// PII redaction, display side (Session 6, audit item 7): evidence shown
// in the drawer is masked by default - emails, phones, national IDs and
// card numbers - and each instance can be revealed individually with an
// explicit click. The raw bytes live in the local store (the engine's
// PostgreSQL schema); masking here is presentation-only so exports (which go
// through the backend's report.Build redaction) never contain the raw values
// at all.

const RE_EMAIL = /[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}/g;
const RE_PHONE_NA = /\(\d{3}\)\s?\d{3}[-.]\d{4}\b/g;
const RE_PHONE_DASH = /\b\d{3}[-.]\d{3}[-.]\d{4}\b/g;
const RE_PHONE_INTL = /\+\d{1,3}[\s.\-]\d{2,4}[\s.\-]\d{3,4}[\s.\-]\d{3,4}\b/g;
const RE_PHONE_COMPACT = /\+\d{1,3}\d{7,12}\b/g;
const RE_NATIONAL_ID = /\b\d{3}-\d{2}-\d{4}\b/g;
const RE_CARD = /\b(?:\d{4}[\s-]?){3}\d{1,4}\b/g;

function maskEmail(s: string): string {
  const at = s.indexOf("@");
  if (at <= 0) return "[email withheld]";
  return s.slice(0, 1) + "***" + s.slice(at);
}

export function redactPII(text: string): string {
  return text
    .replace(RE_EMAIL, maskEmail)
    .replace(RE_PHONE_NA, "[phone withheld]")
    .replace(RE_PHONE_DASH, "[phone withheld]")
    .replace(RE_PHONE_INTL, "[phone withheld]")
    .replace(RE_PHONE_COMPACT, "[phone withheld]")
    .replace(RE_NATIONAL_ID, "***-**-****")
    .replace(RE_CARD, "[card withheld]");
}

// Redacted renders text masked by default; the reveal button appears
// ONLY when the text actually contains something masked, and reveals
// that one instance (never the whole finding).
export function Redacted(props: { text: string }) {
  const [revealed, setRevealed] = useState(false);
  const masked = redactPII(props.text);
  const touchesPII = masked !== props.text;
  if (!touchesPII) return <>{props.text}</>;
  if (revealed) {
    return (
      <>
        {props.text}{" "}
        <button className="btn-back" style={{ fontSize: 11, padding: "1px 7px" }} onClick={() => setRevealed(false)}>
          re-mask
        </button>
      </>
    );
  }
  return (
    <>
      {masked}{" "}
      <button
        className="btn-curl"
        style={{ fontSize: 11, padding: "1px 7px" }}
        title="show the raw value stored locally (this instance only)"
        onClick={() => setRevealed(true)}
      >
        reveal
      </button>
    </>
  );
}
