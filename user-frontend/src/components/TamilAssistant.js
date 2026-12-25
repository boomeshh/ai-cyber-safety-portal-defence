import { useState } from "react";
import { getAuthHeaders } from "../utils/auth";
import "./TamilAssistant.css";

const API = process.env.REACT_APP_API_BASE_URL || "https://ai-cyber-safety-portal-defence.onrender.com";

export default function TamilAssistant() {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [reply, setReply] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const ask = async (event) => {
    event.preventDefault();
    if (!query.trim()) return;
    setBusy(true);
    setReply("");
    setError("");
    try {
      const response = await fetch(`${API}/tamil-assistant`, {
        method: "POST",
        headers: { ...getAuthHeaders(), "Content-Type": "application/json" },
        body: JSON.stringify({ query, mode: "faq" }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "Assistant is unavailable.");
      setReply(data.reply);
    } catch (requestError) {
      setError(requestError.message || "Could not reach the assistant.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="tamil-assistant">
      <button
        className="tamil-assistant-launch"
        type="button"
        aria-expanded={open}
        onClick={() => setOpen((value) => !value)}
      >
        {open ? "Close" : "தமிழ் Assistant"}
      </button>
      {open ? (
        <section className="tamil-assistant-panel" aria-label="Tamil Assistant">
          <div className="tamil-assistant-heading">
            <strong>Tamil Assistant</strong>
            <button type="button" aria-label="Close Tamil Assistant" onClick={() => setOpen(false)}>×</button>
          </div>
          <p className="tamil-assistant-note">
            FAQ and reporting help. Do not include personal details; your query is not sent to Google AI.
          </p>
          <form onSubmit={ask}>
            <label htmlFor="user-tamil-assistant-query">Ask in Tamil, English, or Tanglish</label>
            <textarea
              id="user-tamil-assistant-query"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              maxLength={1000}
              rows={3}
              placeholder="How do I report a suspicious link?"
            />
            <button className="tamil-assistant-submit" type="submit" disabled={busy || !query.trim()}>
              {busy ? "Checking..." : "Ask"}
            </button>
          </form>
          {error ? <p className="tamil-assistant-error" role="alert">{error}</p> : null}
          {reply ? <p className="tamil-assistant-reply" role="status">{reply}</p> : null}
        </section>
      ) : null}
    </div>
  );
}
