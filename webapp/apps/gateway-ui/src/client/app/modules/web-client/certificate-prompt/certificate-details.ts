import type { ServerCertificate } from '@devolutions/iron-remote-desktop-vnc';

export interface CertificateField {
  name: string;
  value: string;
}

/** The rows of the viewer's Details tab, in order; only the thumbprints when the certificate could not be read. */
export function certificateFields({ sha1, sha256, details }: ServerCertificate): CertificateField[] {
  const thumbprints = [
    { name: 'Thumbprint', value: sha1.toUpperCase() },
    { name: 'Thumbprint (SHA-256)', value: sha256.toUpperCase() },
  ];
  if (!details) {
    return thumbprints;
  }

  return [
    { name: 'Version', value: `V${details.version}` },
    { name: 'Serial number', value: details.serialNumber.toUpperCase() },
    { name: 'Signature algorithm', value: details.signatureAlgorithm },
    { name: 'Issuer', value: details.issuer },
    { name: 'Valid from', value: formatFullDate(details.validFrom) },
    { name: 'Valid to', value: formatFullDate(details.validTo) },
    { name: 'Subject', value: details.subject },
    { name: 'Public key', value: details.publicKey },
    ...thumbprints,
    ...details.extensions,
  ];
}

export function formatShortDate(date: Date): string {
  return date.toLocaleString(undefined, {
    year: 'numeric',
    month: 'numeric',
    day: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
  });
}

function formatFullDate(date: Date): string {
  return date.toLocaleString(undefined, { dateStyle: 'full', timeStyle: 'medium' });
}
