"use strict";

const SessionPolicy = (() => {
  const events = ["sign-in","request","sensitive","reauthenticate","password-change","sign-out","sign-out-all"];
  const outcomes = ["allowed","no-session","idle-expired","absolute-expired","revoked","reauth-required"];
  function validMinute(value, limit) { return Number.isInteger(value) && value>=0 && value<=limit; }

  function evaluate(policy, timeline) {
    for (const label of ["idle","absolute","fresh"]) {
      if (!validMinute(policy[label],43200) || policy[label] === 0) {
        throw new Error("Policy limits must be whole minutes from 1 to 43,200.");
      }
    }
    if (policy.idle>policy.absolute || policy.fresh>policy.absolute) throw new Error("Idle and freshness limits must fit inside the absolute limit.");
    if (typeof policy.revokeOthers !== "boolean") throw new Error("Choose whether password changes revoke other devices.");
    if (!Array.isArray(timeline) || !timeline.length || timeline.length>100) throw new Error("Enter 1 to 100 events.");
    const sessions = new Map();
    let previous = 0;

    function status(session, minute) {
      if (!session) return "no-session";
      if (session.ended) return session.ended;
      // Record the boundary that the session would actually reach first.
      const idleAt = session.last + policy.idle;
      const absoluteAt = session.born + policy.absolute;
      if (minute >= Math.min(idleAt,absoluteAt)) {
        session.ended = absoluteAt <= idleAt ? "absolute-expired" : "idle-expired";
        return session.ended;
      }
      return "allowed";
    }

    return timeline.map((event,i) => {
      const {minute,device,action,expect}=event;
      if (!validMinute(minute,1000000) || minute<previous) throw new Error("Event "+(i+1)+" has an invalid or out-of-order minute.");
      if (typeof device!=="string" || !device.trim() || device!==device.trim() || device.length>40) throw new Error("Give event "+(i+1)+" a device name of 1 to 40 characters.");
      if (!events.includes(action) || (expect && !outcomes.includes(expect))) throw new Error("Event "+(i+1)+" has an unsupported action or expectation.");
      previous=minute;

      const session = sessions.get(device);
      let outcome = action==="sign-in" ? "allowed" : status(session,minute);
      if (outcome==="allowed") {
        if (action==="sign-in") sessions.set(device,{born:minute,last:minute,authenticated:minute});
        else if (action==="sign-out") session.ended="revoked";
        else if (action==="sign-out-all") {
          for (const s of sessions.values()) if (status(s,minute)==="allowed") s.ended="revoked";
        } else if (["sensitive","password-change"].includes(action) && minute-session.authenticated>=policy.fresh) {
          outcome="reauth-required";
        } else {
          session.last=minute;
          if (action==="reauthenticate") session.authenticated=minute;
          if (action==="password-change" && policy.revokeOthers) {
            for (const [name,s] of sessions) if (name!==device && status(s,minute)==="allowed") s.ended="revoked";
          }
        }
      }
      return {minute,device,action,expect:expect||"",outcome,match:expect ? outcome===expect : null};
    });
  }
  return {events,outcomes,evaluate};
})();

if (typeof module !== "undefined") module.exports = SessionPolicy;
