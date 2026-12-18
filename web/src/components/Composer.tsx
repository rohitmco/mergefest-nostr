import { useState, type FormEvent } from "react";
import { finalizeEvent, type Event, type Relay } from "nostr-tools";
import {
  addDaysToIsoDate,
  istDateTimeToUnix,
  slugifyDTag,
  unixToIstInputs,
  type CalendarEvent,
  type CalendarKind,
} from "../lib/events";
import { hashtagTags } from "../lib/hashtags";
import { replyTags } from "../lib/threads";

type Props = {
  relay: Relay;
  secretKey: Uint8Array;
  /** Whether the relay is connected. Without it you can write, but not post. */
  connected: boolean;
  reply?: { parent: Event; close: () => void };
  canCreateEvents?: boolean;
  editingEvent?: CalendarEvent | null;
  onCancelEdit?: () => void;
};

const MANAGED_EVENT_TAGS = new Set([
  "d",
  "title",
  "name",
  "start",
  "start_tzid",
  "end",
  "location",
  "t",
]);

function initialEventFields(editingEvent: CalendarEvent | null) {
  if (!editingEvent) {
    return {
      mode: "post" as const,
      eventKind: 31923 as CalendarKind,
      title: "",
      startDate: "",
      endDate: "",
      startTime: "18:00",
      endTime: "",
      location: "",
      description: "",
    };
  }
  if (editingEvent.kind === 31922) {
    const inclusiveEnd = editingEvent.end ? addDaysToIsoDate(editingEvent.end, -1) : "";
    return {
      mode: "event" as const,
      eventKind: 31922 as CalendarKind,
      title: editingEvent.title,
      startDate: editingEvent.start,
      endDate: inclusiveEnd > editingEvent.start ? inclusiveEnd : "",
      startTime: "18:00",
      endTime: "",
      location: editingEvent.location ?? "",
      description: editingEvent.description,
    };
  }
  const startIst = unixToIstInputs(Number(editingEvent.start));
  const endIst = editingEvent.end ? unixToIstInputs(Number(editingEvent.end)) : null;
  return {
    mode: "event" as const,
    eventKind: 31923 as CalendarKind,
    title: editingEvent.title,
    startDate: startIst.date,
    endDate: endIst && endIst.date !== startIst.date ? endIst.date : "",
    startTime: startIst.time,
    endTime: endIst ? endIst.time : "",
    location: editingEvent.location ?? "",
    description: editingEvent.description,
  };
}

export function Composer({
  relay,
  secretKey,
  connected,
  reply,
  canCreateEvents = false,
  editingEvent = null,
  onCancelEdit,
}: Props) {
  const initial = initialEventFields(editingEvent);
  const [mode, setMode] = useState<"post" | "event">(initial.mode);
  const [text, setText] = useState("");

  // Event fields (NIP-52)
  const [eventKind, setEventKind] = useState<CalendarKind>(initial.eventKind);
  const [title, setTitle] = useState(initial.title);
  const [startDate, setStartDate] = useState(initial.startDate);
  const [endDate, setEndDate] = useState(initial.endDate);
  const [startTime, setStartTime] = useState(initial.startTime);
  const [endTime, setEndTime] = useState(initial.endTime);
  const [location, setLocation] = useState(initial.location);
  const [description, setDescription] = useState(initial.description);

  const [sending, setSending] = useState(false);
  const [error, setError] = useState("");

  function resetEventForm() {
    setTitle("");
    setStartDate("");
    setEndDate("");
    setStartTime("18:00");
    setEndTime("");
    setLocation("");
    setDescription("");
  }

  async function submitPost(e: FormEvent) {
    e.preventDefault();
    const content = text.trim();
    if (sending || !content || !connected) return;

    setSending(true);
    setError("");
    try {
      const event = finalizeEvent(
        {
          kind: 1,
          created_at: Math.floor(Date.now() / 1000),
          tags: [...(reply ? replyTags(reply.parent) : []), ...hashtagTags(content)],
          content,
        },
        secretKey,
      );
      await relay.publish(event);
      setText("");
      reply?.close();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSending(false);
    }
  }

  async function submitEvent(e: FormEvent) {
    e.preventDefault();
    const cleanTitle = title.trim();
    if (!cleanTitle || !startDate || !connected) return;

    setSending(true);
    setError("");
    try {
      const activeKind: CalendarKind = editingEvent ? editingEvent.kind : eventKind;
      const dTag = editingEvent ? editingEvent.dTag : slugifyDTag(cleanTitle);
      const tags: string[][] = [
        ["d", dTag],
        ["title", cleanTitle],
      ];

      if (activeKind === 31922) {
        tags.push(["start", startDate]);
        if (endDate && endDate >= startDate) {
          tags.push(["end", addDaysToIsoDate(endDate, 1)]);
        }
      } else {
        if (!startTime) {
          setError("Please choose a start time.");
          setSending(false);
          return;
        }
        const startTs = istDateTimeToUnix(startDate, startTime);
        tags.push(["start", String(startTs)]);
        tags.push(["start_tzid", "Asia/Kolkata"]);
        if (endTime || endDate) {
          const effectiveEndDate = endDate || startDate;
          const effectiveEndTime = endTime || startTime;
          let endTs = istDateTimeToUnix(effectiveEndDate, effectiveEndTime);
          if (!endDate && endTs <= startTs) {
            endTs += 24 * 60 * 60;
          } else if (endTs <= startTs) {
            setError("End date and time must be after start.");
            setSending(false);
            return;
          }
          tags.push(["end", String(endTs)]);
        }
      }

      if (location.trim()) {
        tags.push(["location", location.trim()]);
      }

      // Preserve any existing tags that the edit form doesn't manage directly (such as seeded #quiz tags).
      const seenHashtags = new Set<string>();
      if (editingEvent) {
        for (const existingTag of editingEvent.rawTags) {
          if (!Array.isArray(existingTag) || existingTag.length === 0) continue;
          if (!MANAGED_EVENT_TAGS.has(existingTag[0])) {
            tags.push([...existingTag]);
          } else if (existingTag[0] === "t" && typeof existingTag[1] === "string") {
            const normalized = existingTag[1].toLowerCase();
            if (!seenHashtags.has(normalized)) {
              seenHashtags.add(normalized);
              tags.push(["t", normalized]);
            }
          }
        }
      }
      for (const tag of hashtagTags(`${cleanTitle}\n${description}`)) {
        if (!seenHashtags.has(tag[1])) {
          seenHashtags.add(tag[1]);
          tags.push(tag);
        }
      }

      const event = finalizeEvent(
        {
          kind: activeKind,
          created_at: Math.floor(Date.now() / 1000),
          tags,
          content: description.trim(),
        },
        secretKey,
      );
      await relay.publish(event);
      resetEventForm();
      if (editingEvent && onCancelEdit) {
        onCancelEdit();
      } else {
        setMode("post");
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSending(false);
    }
  }

  const showEventForm = Boolean(editingEvent) || (canCreateEvents && mode === "event");
  const isWholeDay = editingEvent ? editingEvent.kind === 31922 : eventKind === 31922;

  return (
    <section className="composer">
      {canCreateEvents && !editingEvent && (
        <div className="composer-tabs" role="tablist" aria-label="Composer mode">
          <button
            type="button"
            className={mode === "post" ? "tab active" : "tab"}
            onClick={() => (setMode("post"), setError(""))}
          >
            Post
          </button>
          <button
            type="button"
            className={mode === "event" ? "tab active" : "tab"}
            onClick={() => (setMode("event"), setError(""))}
          >
            Event
          </button>
        </div>
      )}

      {!showEventForm ? (
        <form onSubmit={submitPost}>
          <textarea
            value={text}
            onChange={(e) => {
              setText(e.target.value);
            }}
            placeholder={reply ? "Write a reply…" : "What's happening on campus?"}
            aria-label={reply ? "New reply" : "New post"}
            readOnly={sending}
            rows={3}
          />
          {!connected && (
            <p className="composer-offline">
              You're offline. You can post again once you're reconnected.
            </p>
          )}
          <div className="composer-footer">
            {error && <p className="error">{error}</p>}
            {reply && (
              <button type="button" className="link" disabled={sending} onClick={reply.close}>
                Cancel
              </button>
            )}
            <button type="submit" disabled={sending || !connected || !text.trim()}>
              {sending ? "Posting…" : reply ? "Send reply" : "Post"}
            </button>
          </div>
        </form>
      ) : (
        <form onSubmit={submitEvent}>
          <div className="event-form-header">
            <strong>{editingEvent ? "Edit event" : "New campus event"}</strong>
            {!editingEvent && (
              <div className="event-kind-toggle">
                <button
                  type="button"
                  className={eventKind === 31923 ? "tab active" : "tab"}
                  onClick={() => setEventKind(31923)}
                  disabled={!connected}
                >
                  Set time
                </button>
                <button
                  type="button"
                  className={eventKind === 31922 ? "tab active" : "tab"}
                  onClick={() => setEventKind(31922)}
                  disabled={!connected}
                >
                  Whole day
                </button>
              </div>
            )}
          </div>

          <label>
            Title
            <input
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="General Quiz"
              disabled={!connected}
              required
            />
          </label>

          <div className="event-form-grid">
            <label>
              Date
              <input
                type="date"
                value={startDate}
                onChange={(e) => setStartDate(e.target.value)}
                disabled={!connected}
                required
              />
            </label>

            {isWholeDay ? (
              <label>
                End date (optional)
                <input
                  type="date"
                  value={endDate}
                  min={startDate || undefined}
                  onChange={(e) => setEndDate(e.target.value)}
                  disabled={!connected}
                />
              </label>
            ) : (
              <>
                <label>
                  Start time (IST)
                  <input
                    type="time"
                    value={startTime}
                    onChange={(e) => setStartTime(e.target.value)}
                    disabled={!connected}
                    required
                  />
                </label>
                <label>
                  End date (optional)
                  <input
                    type="date"
                    value={endDate}
                    min={startDate || undefined}
                    onChange={(e) => setEndDate(e.target.value)}
                    disabled={!connected}
                  />
                </label>
                <label>
                  End time (optional)
                  <input
                    type="time"
                    value={endTime}
                    onChange={(e) => setEndTime(e.target.value)}
                    disabled={!connected}
                  />
                </label>
              </>
            )}

            <label>
              Place
              <input
                value={location}
                onChange={(e) => setLocation(e.target.value)}
                placeholder="LHC"
                disabled={!connected}
              />
            </label>
          </div>

          <label>
            Details (optional)
            <textarea
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Teams of two, no registration."
              rows={2}
              disabled={!connected}
            />
          </label>

          {!connected && (
            <p className="composer-offline">
              You're offline. You can publish events again once you're reconnected.
            </p>
          )}

          <div className="composer-footer">
            {error && <p className="error">{error}</p>}
            {editingEvent && onCancelEdit && (
              <button
                type="button"
                className="link"
                onClick={() => {
                  resetEventForm();
                  onCancelEdit();
                }}
              >
                Cancel
              </button>
            )}
            <button type="submit" disabled={sending || !connected || !title.trim() || !startDate}>
              {sending ? "Saving…" : editingEvent ? "Save changes" : "Publish event"}
            </button>
          </div>
        </form>
      )}
    </section>
  );
}
