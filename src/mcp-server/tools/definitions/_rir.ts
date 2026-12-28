/**
 * @fileoverview Shared RIR contact and holder fields for IP and ASN tools.
 * @module mcp-server/tools/definitions/_rir
 */
import { z } from '@cyanheads/mcp-ts-core';
import { literal } from './_literal.js';

/** Additional contacts are opt-in because they may identify individuals. */
export const includeContacts = z
  .boolean()
  .default(false)
  .describe(
    'Include all registry contacts with non-registrant roles, including personal contact details when published.',
  );

const status = z
  .enum(['invalid', 'validated', 'unvalidated'])
  .optional()
  .describe(
    'Registry validation of the ARIN contact or a specific APNIC mailbox. Omitted without evidence.',
  );
const note = z.string().optional().describe('Registry remark supporting the validation status.');

/** Registry statements stay separate from registration country and routing data. */
export const rirFields = {
  abuse_email: z
    .string()
    .optional()
    .describe(
      'Preferred usable abuse contact email, with registry validation evidence when available.',
    ),
  description: z
    .string()
    .optional()
    .describe('Registry description lines when the organization is unknown.'),
  org_address: z
    .string()
    .optional()
    .describe('Postal address of the named organization, independent of the registered country.'),
  abuse_email_status: status,
  abuse_note: note,
  contacts_hint: z
    .string()
    .optional()
    .describe('How to request published contacts when no usable abuse email is listed.'),
  contacts: z
    .array(
      z
        .object({
          handle: z.string().optional().describe('Registry identifier of the contact.'),
          roles: z.array(z.string()).describe('All roles published for this contact.'),
          name: z.string().optional().describe('Published full name.'),
          kind: z.string().optional().describe('Contact kind such as individual, group or org.'),
          emails: z.array(z.string()).describe('Distinct mailbox addresses in registry order.'),
          phones: z.array(z.string()).describe('Distinct telephone values in registry order.'),
          status,
          note,
          email_statuses: z
            .array(
              z
                .object({
                  email: z.string().describe('Mailbox identified by the registry.'),
                  status: z
                    .enum(['invalid', 'validated'])
                    .describe('Validation for this address only.'),
                  note: z.string().describe('Full remark supporting the mailbox status.'),
                })
                .describe('Validation of one mailbox on this contact.'),
            )
            .optional()
            .describe('Per-address evidence for contacts listing multiple email addresses.'),
        })
        .describe('Registry point of contact and its published roles.'),
    )
    .optional()
    .describe(
      'Non-registrant points of contact in registry order, merged by handle when available.',
    ),
};

/** Preserve the scope of every validation claim on the text surface. */
export function formatRir(result: z.output<z.ZodObject<typeof rirFields>>) {
  const lines: string[] = [];
  if (result.org_address) lines.push(`**Organization address:** ${literal(result.org_address)}`);
  if (result.description) lines.push(`**Registry description:** ${literal(result.description)}`);
  if (result.abuse_email) lines.push(`**Abuse Email:** ${literal(result.abuse_email)}`);
  if (result.abuse_email_status)
    lines.push(`**Abuse contact validation:** ${result.abuse_email_status}`);
  if (result.abuse_note !== undefined) lines.push(`**Abuse note:** ${literal(result.abuse_note)}`);
  if (result.contacts_hint) lines.push(result.contacts_hint);
  if (result.contacts) {
    lines.push(`**Registry contacts:** ${result.contacts.length}`);
    for (const contact of result.contacts) {
      lines.push(`**Roles:** ${contact.roles.map(literal).join(', ')}`);
      if (contact.handle) lines.push(`**Contact handle:** ${literal(contact.handle)}`);
      if (contact.name) lines.push(`**Contact name:** ${literal(contact.name)}`);
      if (contact.kind) lines.push(`**Kind:** ${literal(contact.kind)}`);
      lines.push(
        `**Emails:** ${contact.emails.map(literal).join(', ') || 'None listed'}`,
        `**Phones:** ${contact.phones.map(literal).join(', ') || 'None listed'}`,
      );
      if (contact.status) lines.push(`**Validation:** ${contact.status}`);
      if (contact.note !== undefined) lines.push(`**Note:** ${literal(contact.note)}`);
      for (const entry of contact.email_statuses ?? [])
        lines.push(
          `**Mailbox:** ${literal(entry.email)} — ${entry.status}`,
          `**Note:** ${literal(entry.note)}`,
        );
    }
  }
  return lines;
}
