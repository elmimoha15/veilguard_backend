import * as React from 'react';
import { Section } from '@react-email/components';
import { Layout, Btn, Heading, Paragraph } from './components.js';

/**
 * Verified (pivot Phase 1) emails. Calm, plain English, no dashes. We never say
 * an app is "secure"; we say what was tested and when.
 */

/** A verified app got a new issue that blocks verification. Sent at once; the public badge waits out the grace window. */
export function VerificationIssues({ appName, changesOn, ctaUrl }: { appName: string; changesOn: string; ctaUrl: string }) {
  return (
    <Layout preview={`A new issue needs fixing to keep ${appName} verified`}>
      <Heading>A new issue needs your attention</Heading>
      <Paragraph>
        Our latest test of {appName} found an issue that needs fixing to keep your Veilguard verification.
        Your public badge and page still show your last tested state until {changesOn}.
      </Paragraph>
      <Paragraph>Fix it and run a new scan before then, and your badge stays as it is.</Paragraph>
      <Section style={{ padding: '8px 0 4px' }}>
        <Btn href={ctaUrl}>See what to fix</Btn>
      </Section>
    </Layout>
  );
}

/** The public page stopped showing "verified". */
export function VerificationLapsed({ appName, reasonText, ctaUrl, pageUrl }: { appName: string; reasonText: string; ctaUrl: string; pageUrl: string }) {
  return (
    <Layout preview={`${appName} is not currently verified`}>
      <Heading>{appName} is not currently verified</Heading>
      <Paragraph>{reasonText}</Paragraph>
      <Paragraph muted>Your public page at {pageUrl} now says "Not currently verified". It updates as soon as this is sorted.</Paragraph>
      <Section style={{ padding: '8px 0 4px' }}>
        <Btn href={ctaUrl}>Get verified again</Btn>
      </Section>
    </Layout>
  );
}

/** The included upkeep period is ending and the account has no paid plan. */
export function UpkeepEnding({ appName, endsOn, ctaUrl }: { appName: string; endsOn: string; ctaUrl: string }) {
  return (
    <Layout preview={`Your ${appName} badge needs the Guard plan after ${endsOn}`}>
      <Heading>Keep your badge live</Heading>
      <Paragraph>
        The badge for {appName} is included until {endsOn}. After that it stays live only with the Guard plan,
        which keeps re-testing your app and tells you the moment something changes.
      </Paragraph>
      <Section style={{ padding: '8px 0 4px' }}>
        <Btn href={ctaUrl}>Keep my badge live</Btn>
      </Section>
      <Paragraph muted>If you do nothing, your public page will say the verification has expired.</Paragraph>
    </Layout>
  );
}

/** The daily ownership re-check failed once. One more failure lapses the verification. */
export function OwnershipCheckFailed({ appName, subject, ctaUrl }: { appName: string; subject: string; ctaUrl: string }) {
  return (
    <Layout preview={`We could not confirm you still own ${subject}`}>
      <Heading>We could not confirm ownership</Heading>
      <Paragraph>
        Today we could not find the Veilguard verification proof for {subject}, the site behind {appName}.
        This usually means the DNS record, meta tag or file was removed during a change.
      </Paragraph>
      <Paragraph>Put it back and nothing changes. If tomorrow's check also fails, the verification will stop.</Paragraph>
      <Section style={{ padding: '8px 0 4px' }}>
        <Btn href={ctaUrl}>Check my ownership proof</Btn>
      </Section>
    </Layout>
  );
}
