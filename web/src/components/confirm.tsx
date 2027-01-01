import { useEffect, useRef, useState } from "react";

// One confirmation box for every delete. Any module calls confirmDelete() and
// awaits the answer; <ConfirmHost /> in App draws it. Cancel has the focus, so
// a second quick click or Enter never deletes.
type Choice = { value: string; label: string };
type Ask = { title: string; body: string; action: string; choices?: Choice[]; done: (ok: boolean, choice: string) => void };
let open: ((a: Ask) => void) | null = null;

export function confirmDelete(title: string, body = "This cannot be undone.", action = "Delete"): Promise<boolean> {
  return new Promise((done) => { if (open) open({ title, body, action, done }); else done(false); });
}

// chooseDelete is the same box with a choice of what to delete. It resolves to
// the chosen value, or null when cancelled. The first choice is preselected.
export function chooseDelete(title: string, body: string, choices: Choice[], action = "Delete"): Promise<string | null> {
  return new Promise((done) => {
    if (open) open({ title, body, action, choices, done: (ok, choice) => done(ok ? choice : null) });
    else done(null);
  });
}

export function ConfirmHost() {
  const [ask, setAsk] = useState<Ask | null>(null);
  const [choice, setChoice] = useState("");
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    open = (a) => { setChoice(a.choices?.[0]?.value ?? ""); setAsk((cur) => { cur?.done(false, ""); return a; }); };
    return () => { open = null; };
  }, []);
  useEffect(() => { if (ask && !ref.current?.open) ref.current?.showModal(); }, [ask]);
  if (!ask) return null;
  const answer = (ok: boolean) => { ref.current?.close(); setAsk(null); ask.done(ok, choice); };
  return (
    <dialog
      ref={ref}
      className="confirm"
      aria-labelledby="confirm-title"
      aria-describedby="confirm-body"
      onCancel={(e) => { e.preventDefault(); answer(false); }}
      onClick={(e) => { if (e.target === e.currentTarget) answer(false); }}
      onKeyDown={(e) => e.stopPropagation()}
    >
      <div className="confirm-box">
        <h3 id="confirm-title">{ask.title}</h3>
        <p id="confirm-body">{ask.body}</p>
        {ask.choices && (
          <div className="confirm-choices" role="radiogroup" aria-labelledby="confirm-title">
            {ask.choices.map((c) => (
              <label key={c.value}>
                <input type="radio" name="confirm-choice" checked={choice === c.value} onChange={() => setChoice(c.value)} />
                {c.label}
              </label>
            ))}
          </div>
        )}
        <div className="confirm-foot">
          <button className="b" autoFocus onClick={() => answer(false)}>Cancel</button>
          <button className="b danger" onClick={() => answer(true)}>{ask.action}</button>
        </div>
      </div>
    </dialog>
  );
}
