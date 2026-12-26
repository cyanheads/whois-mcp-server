/**
 * @fileoverview RDAP role selection and jCard evidence for registries, registrars and RIRs.
 * @module services/rdap/rdap-entities
 */
import { normalizeDomainName } from '@/domain-name.js';
import type { NormalizedDomain, RdapDomainRaw, RdapEntity, VCard } from './types.js';

/** Extract vCard field value by field name */
function vcardField(vcard: VCard, fieldName: string, nonBlank = false): string | undefined {
  if (!Array.isArray(vcard)) return;
  for (const entry of vcard) {
    if (Array.isArray(entry) && entry[0] === fieldName) {
      const val = entry[3];
      const text = Array.isArray(val) ? val[0] : val;
      if (typeof text === 'string' && (!nonBlank || text.trim())) return text;
    }
  }
  return;
}

/** Extract fn (full name / org name) from an entity's vcard */
function entityName(entity: RdapEntity): string | undefined {
  if (!entity.vcardArray) return;
  const vcard = entity.vcardArray[1];
  return vcardField(vcard, 'fn');
}

/** Walk in provider order without recursing down an untrusted entity tree. */
function* entitiesByRole(entities: RdapEntity[], role: string): Generator<RdapEntity, undefined> {
  if (!Array.isArray(entities)) return;
  const stack = [entities.values()];
  while (stack.length) {
    const next = stack.at(-1)?.next();
    if (!next || next.done) {
      stack.pop();
      continue;
    }
    const entity = next.value;
    if (Array.isArray(entity?.roles) && entity.roles.includes(role)) yield entity;
    if (Array.isArray(entity?.entities)) stack.push(entity.entities.values());
  }
}

/** Extract registrar IANA ID from publicIds */
function registrarIanaId(entity: RdapEntity): string | undefined {
  return entity.publicIds?.find((p) => p.type === 'IANA Registrar ID')?.identifier;
}

const REDACTED_VALUES = new Set([
  'REDACTED FOR PRIVACY',
  'REDACTED REGISTRANT',
  'REDACTED',
  'DATA REDACTED',
  'NOT DISCLOSED',
]);
function placeholder(value: string | undefined) {
  return value !== undefined && REDACTED_VALUES.has(value.trim().toUpperCase());
}

function publicText(value: unknown): value is string {
  return typeof value === 'string' && value.trim() !== '' && !placeholder(value);
}

/** Preserve the published spelling, including international and quoted mailboxes. */
function usableEmail(value: string): boolean {
  const text = value.trim();
  const at = text.lastIndexOf('@');
  if (at <= 0 || !normalizeDomainName(text.slice(at + 1), 'registration')) return false;
  const local = text.slice(0, at);
  if (local.startsWith('"')) return /^"(?:[^"\\\r\n]|\\[^\r\n])*"$/.test(local);
  return (
    !local.startsWith('.') &&
    !local.endsWith('.') &&
    !local.includes('..') &&
    !/[\s\p{Cc}()<>,:;@\\[\]"]/u.test(local)
  );
}

/** RFC 3966 parameters have distinct grammars. Unknown parameters may be flags. */
function usableParameters(parameters: string[], globalNumber: boolean): boolean {
  const seen = new Set<string>();
  for (const part of parameters) {
    const equal = part.indexOf('=');
    const name = (equal < 0 ? part : part.slice(0, equal)).toLowerCase();
    const value = equal < 0 ? '' : part.slice(equal + 1);
    if (!/^[a-z0-9-]+$/.test(name) || seen.has(name)) return false;
    seen.add(name);
    if (name === 'ext') {
      if (!/^[\d().-]+$/.test(value) || !/[0-9]/.test(value)) return false;
    } else if (name === 'phone-context') {
      if (
        globalNumber ||
        !(
          /^\+[().-]*\d[\d().-]*$/.test(value) ||
          normalizeDomainName(value.replace(/\.$/, ''), 'registration')
        )
      )
        return false;
    } else if (name === 'isub') {
      if (!/^(?:[a-z0-9_.!~*'()/?:@&=+$,-]|%[0-9a-f]{2})+$/i.test(value)) return false;
    } else if (equal >= 0 && !/^(?:[a-z0-9_.!~*'()[\]/:&+$-]|%[0-9a-f]{2})+$/i.test(value))
      return false;
  }
  return !(seen.has('ext') && seen.has('isub'));
}

/** Registries also publish free text and context-free decimal tel numbers. */
function usablePhone(value: string): boolean {
  const [number = '', ...parameters] = value.trim().replace(/^tel:/i, '').split(';');
  if (!usableParameters(parameters, number.startsWith('+'))) return false;
  if (parameters.some((p) => /^phone-context=/i.test(p)))
    return /^[().-]*[a-f\d*#][a-f\d*#().-]*$/i.test(number);
  return /^\+?[ (.-]*\d[ ()\d.-]*(?:(?:ext\.?|x) *\d+)?$/i.test(number);
}

/** Only contacts nested under the sponsoring registrar can speak for its abuse desk. */
function registrarAbuse(contacts: RdapEntity[]) {
  const result: Pick<NormalizedDomain, 'registrar_abuse_email' | 'registrar_abuse_phone'> = {};
  for (const entity of entitiesByRole(contacts, 'abuse')) {
    const card = entity.vcardArray?.[1];
    if (!Array.isArray(card)) continue;
    for (const entry of card) {
      if (!Array.isArray(entry)) continue;
      const [field, , , value] = entry;
      if (typeof value !== 'string') continue;
      if (field === 'email' && !result.registrar_abuse_email && usableEmail(value))
        result.registrar_abuse_email = value;
      if (field === 'tel' && !result.registrar_abuse_phone && usablePhone(value))
        result.registrar_abuse_phone = value;
      if (result.registrar_abuse_email && result.registrar_abuse_phone) return result;
    }
  }
  return result;
}

/** Keep the country and region on the same address, even on multi-address cards. */
function registrantAddress(card: VCard | undefined) {
  if (!Array.isArray(card)) return {};
  for (const entry of card) {
    if (!Array.isArray(entry) || entry[0] !== 'adr') continue;
    const [, params, , components] = entry;
    if (!Array.isArray(components)) continue;
    const cc = params?.cc ?? params?.CC;
    const country = (Array.isArray(cc) ? cc : [cc]).find(
      (value): value is string => publicText(value) && /^[a-z]{2}$/i.test(value),
    );
    const regions = components[4];
    const region = (Array.isArray(regions) ? regions : [regions]).find(publicText);
    if (country || region)
      return {
        ...(country ? { registrant_country: country } : {}),
        ...(region ? { registrant_region: region } : {}),
      };
  }
  return {};
}

/** Registrant organization and explicit, scoped privacy evidence; absence stays unknown. */
export function registrantEvidence(raw: RdapDomainRaw, source: 'registry' | 'registrar') {
  const registrant = entitiesByRole(raw.entities ?? [], 'registrant').next().value;
  const org = registrant?.vcardArray ? vcardField(registrant.vcardArray[1], 'org') : undefined;
  const entityRedaction =
    registrant &&
    (placeholder(entityName(registrant)) ||
      placeholder(org) ||
      (registrant.redacted?.length ?? 0) > 0 ||
      registrant.remarks?.some((remark) =>
        /redact|privacy/i.test([remark.title, ...(remark.description ?? [])].join(' ')),
      ));
  const scopedRedaction = raw.redacted?.some((entry) =>
    /registrant/i.test(
      [entry.name?.type, entry.name?.description, entry.prePath, entry.postPath].join(' '),
    ),
  );
  return {
    ...(source === 'registrar' ? registrantAddress(registrant?.vcardArray?.[1]) : {}),
    ...(org && !placeholder(org) ? { registrant_org: org } : {}),
    registrant_redacted: entityRedaction || scopedRedaction ? true : null,
  };
}

/** Keep the registrar identity and abuse desk scoped to the same registry entity. */
export function registrarEvidence(entities: RdapEntity[]) {
  const entity = entitiesByRole(entities, 'registrar').next().value;
  if (!entity) return {};
  const registrar = entityName(entity);
  const id = registrarIanaId(entity);
  return {
    ...(registrar !== undefined ? { registrar } : {}),
    ...(id !== undefined ? { registrar_iana_id: id } : {}),
    ...registrarAbuse(entity.entities ?? []),
  };
}

/** Find the first usable abuse email in provider entity order, including nested contacts. */
export function firstAbuseEmail(entities: RdapEntity[]): string | undefined {
  for (const entity of entitiesByRole(entities, 'abuse')) {
    const card = entity.vcardArray?.[1];
    if (Array.isArray(card)) {
      const email = vcardField(card, 'email', true);
      if (email !== undefined) return email;
    }
  }
  return;
}

/** RIPE assigns the registrant role to maintainers as well as organizations. */
export function rirOrganization(
  entities: RdapEntity[],
  rir: string | undefined,
): string | undefined {
  if (rir === 'RIPE') {
    for (const entity of entities) {
      const card = entity.vcardArray?.[1];
      if (
        entity.roles?.includes('registrant') &&
        Array.isArray(card) &&
        vcardField(card, 'kind') === 'org'
      ) {
        const name = vcardField(card, 'fn', true);
        if (name !== undefined) return name;
      }
    }
    return;
  }
  const registrant = entitiesByRole(entities, 'registrant').next().value;
  return registrant ? entityName(registrant) : undefined;
}
