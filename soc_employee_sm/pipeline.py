# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
from dataclasses import replace

from .analysts import escalation


def record(context, event):
    event_id = context.store.add(event)
    stored = replace(event, id=event_id)
    incident_id, created = context.store.attach_incident(stored, context.settings.incident_window_minutes)
    context.store.set_incident(event_id, incident_id)
    stored = replace(stored, incident_id=incident_id, signature="incident:%d" % incident_id)
    if event.kind == "attack":
        context.resolver.queue(event.ip)
    incident = context.store.incident(incident_id)
    history = context.store.incident_events(incident_id, limit=50)
    escalate, reason = escalation(incident, history)
    context.store.set_escalation(incident_id, escalate, reason)
    if created and context.analysts is not None:
        context.analysts.submit(incident_id)
    if escalate:
        context.blocklist.consider(context.store.incident(incident_id))
        context.notifier.submit(stored)
    return stored
