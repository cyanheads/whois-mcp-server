/**
 * @fileoverview Regional registry descriptions, organization addresses and contact validation.
 * @module services/rdap/rir-evidence
 */
import { z } from '@cyanheads/mcp-ts-core';
import {
  entitiesByRole,
  publicText,
  rirOrganization,
  usableEmail,
  vcardField,
} from './rdap-entities.js';
import type {
  RdapAutnumRaw,
  RdapEntity,
  RdapIpNetworkRaw,
  RirContact,
  RirEvidence,
  VCard,
} from './types.js';

function address(card: VCard) {
  for (const row of card) {
    if (!Array.isArray(row) || row[0] !== 'adr') continue;
    const [, params, , parts] = row;
    const label = params?.label;
    if (publicText(label)) return label;
    if (!Array.isArray(parts)) continue;
    const lines = parts.flat().filter(publicText);
    if (lines.length) return lines.join('\n');
  }
  return;
}

function organization(
  raw: RdapIpNetworkRaw | RdapAutnumRaw,
  entities: RdapEntity[],
  rir: string | undefined,
): RirEvidence {
  const card = rirOrganization(entities, rir)?.vcardArray?.[1];
  if (Array.isArray(card)) {
    const name = vcardField(card, 'fn', true);
    if (publicText(name)) {
      const postal = vcardField(card, 'kind') === 'org' ? address(card) : undefined;
      return { org_name: name, ...(postal ? { org_address: postal } : {}) };
    }
  }
  if (!Array.isArray(raw.remarks) || (rir !== 'APNIC' && rir !== 'RIPE')) return {};
  const lines: string[] = [];
  for (const remark of raw.remarks) {
    if (!Array.isArray(remark?.description)) continue;
    if (rir === 'APNIC' && remark.title !== 'description') continue;
    if (rir === 'RIPE' && remark.title) continue;
    for (const line of remark.description)
      if (typeof line === 'string' && line.trim()) lines.push(line);
  }
  return lines.length ? { description: lines.join('\n') } : {};
}

type MailboxStatus = NonNullable<RirContact['email_statuses']>[number];
const date = z.iso.date();

/** APNIC names the mailbox in the remark. A validation date for a sibling proves nothing. */
function collectMailboxStatuses(entity: RdapEntity, evidence: Map<string, MailboxStatus>) {
  if (!Array.isArray(entity.remarks)) return;
  for (const remark of entity.remarks) {
    const lines = remark?.description;
    if (!Array.isArray(lines) || !lines.every((line) => typeof line === 'string')) continue;
    const note = lines.join('\n');
    for (const line of lines) {
      const text = line.trim();
      const invalid = text.endsWith(' is invalid');
      const marker = ' was validated on ';
      const split = invalid ? text.length - ' is invalid'.length : text.lastIndexOf(marker);
      if (split <= 0 || (!invalid && !date.safeParse(text.slice(split + marker.length)).success))
        continue;
      const email = text.slice(0, split);
      if (invalid || !evidence.has(email))
        evidence.set(email, { email, status: invalid ? 'invalid' : 'validated', note });
    }
  }
}

function poc(entity: RdapEntity): Pick<RirContact, 'status' | 'note'> {
  const remark = Array.isArray(entity.remarks)
    ? entity.remarks.find((r) => r?.title === 'Unvalidated POC')
    : undefined;
  if (remark) {
    const lines = remark.description;
    return {
      status: 'unvalidated',
      ...(Array.isArray(lines) && lines.length && lines.every((s) => typeof s === 'string')
        ? { note: lines.join('\n') }
        : {}),
    };
  }
  return Array.isArray(entity.status) && entity.status.includes('validated')
    ? { status: 'validated' }
    : {};
}

type Validation = Pick<RirContact, 'status' | 'note'> & { mailboxes?: Map<string, MailboxStatus> };

/** Only evidence can cross cards. Keep each mailbox tied to the roles on its own card. */
function contactCards(entities: RdapEntity[], rir: string | undefined) {
  const cards = [];
  const handles = new Map<string, Validation>();
  for (const entity of entitiesByRole(entities)) {
    const roles = entity.roles?.filter(publicText);
    if (!roles?.some((role) => role !== 'registrant')) continue;
    const handle = publicText(entity.handle) ? entity.handle : undefined;
    const validation: Validation = (handle && handles.get(handle)) || {};
    if (handle) handles.set(handle, validation);
    if (rir === 'APNIC' && entity.remarks) {
      validation.mailboxes ??= new Map();
      collectMailboxStatuses(entity, validation.mailboxes);
    } else if (rir === 'ARIN') {
      const evidence = poc(entity);
      if (evidence.status && (!validation.status || evidence.status === 'unvalidated'))
        Object.assign(validation, evidence);
    }
    cards.push({ entity, roles, handle, validation });
  }
  return cards;
}

/** A default lookup visits contacts without retaining their personal details. */
export function rirEvidence(
  raw: RdapIpNetworkRaw | RdapAutnumRaw,
  rir: string | undefined,
  includeContacts: boolean,
): RirEvidence {
  const entities = Array.isArray(raw.entities) ? raw.entities : [];
  const result = organization(raw, entities, rir);
  const contacts: RirContact[] = [];
  const handles = new Map<string, RirContact>();
  const cards = contactCards(entities, rir);
  for (const { entity, roles, handle, validation } of cards) {
    const abuse = roles.includes('abuse');
    if (!includeContacts && !abuse) continue;
    const card = entity.vcardArray?.[1];
    let contact: RirContact | undefined;
    if (includeContacts) {
      contact = handle ? handles.get(handle) : undefined;
      if (!contact) {
        contact = { ...(handle ? { handle } : {}), roles: [], emails: [], phones: [] };
        if (validation.status) contact.status = validation.status;
        if (validation.note !== undefined) contact.note = validation.note;
        if (handle) handles.set(handle, contact);
        contacts.push(contact);
      }
      for (const role of roles) if (!contact.roles.includes(role)) contact.roles.push(role);
    }
    if (!Array.isArray(card)) continue;
    if (contact) {
      const name = vcardField(card, 'fn', true);
      const kind = vcardField(card, 'kind', true);
      if (publicText(name)) contact.name ??= name;
      if (publicText(kind)) contact.kind ??= kind;
    }
    for (const row of card) {
      if (!Array.isArray(row)) continue;
      const [field, , , value] = row;
      if (!publicText(value)) continue;
      if (field === 'tel' && contact && !contact.phones.includes(value)) contact.phones.push(value);
      if (field !== 'email' || !usableEmail(value)) continue;
      const evidence = validation.mailboxes?.get(value.trim());
      if (contact && !contact.emails.includes(value)) {
        contact.emails.push(value);
        if (evidence) {
          contact.email_statuses ??= [];
          contact.email_statuses.push({ ...evidence, email: value });
        }
      }
      if (!abuse) continue;
      const { status, note } = evidence ?? validation;
      if (result.abuse_email && (result.abuse_email_status !== 'invalid' || status === 'invalid'))
        continue;
      result.abuse_email = value;
      if (status) result.abuse_email_status = status;
      else delete result.abuse_email_status;
      if (note) result.abuse_note = note;
      else delete result.abuse_note;
      if (!includeContacts && status !== 'invalid') return result;
    }
  }
  if (includeContacts) {
    for (const contact of contacts) {
      const single = contact.email_statuses?.[0];
      if (single && contact.emails.length === 1) {
        contact.status = single.status;
        contact.note = single.note;
        delete contact.email_statuses;
      }
    }
    result.contacts = contacts;
  } else if (cards.length && !result.abuse_email)
    result.contacts_hint =
      'Set include_contacts to true for the registry’s other points of contact.';
  return result;
}
