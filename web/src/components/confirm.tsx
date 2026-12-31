import { useEffect, useRef, useState } from "react";

// One confirmation box for every delete. Any module calls confirmDelete() and
// awaits the answer; <ConfirmHost /> in App draws it. Cancel has the focus, so
// a second quick click or Enter never deletes.
type Ask = { title: string; body: string; action: string; done: (ok: boolean) => void };
let open: ((a: Ask) => void) | null = null;

export function confirmDelete(title: string, body = "This cannot be undone.", action = "Delete"): Promise<boolean> {
  return new Promise((done) => { if (open) open({ title, body, action, done }); else done(false); });
}

export function ConfirmHost() {
  const [ask, setAsk] = useState<Ask | null>(null);
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    open = (a) => setAsk((cur) => { cur?.done(false); return a; });
    return () => { open = null; };
  }, []);
  useEffect(() => { if (ask && !ref.current?.open) ref.current?.showModal(); }, [ask]);
  if (!ask) return null;
  const answer = (ok: boolean) => { ref.current?.close(); setAsk(null); ask.done(ok); };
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
        <div className="confirm-foot">
          <button className="btn-secondary" autoFocus onClick={() => answer(false)}>Cancel</button>
          <button className="btn-stop" onClick={() => answer(true)}>{ask.action}</button>
        </div>
      </div>
    </dialog>
  );
}
