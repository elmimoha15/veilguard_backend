import * as React from 'react';
import { Section } from '@react-email/components';
import { Layout, Btn, Heading, Paragraph } from './components.js';

/**
 * Launch Check emails. Calm, plain English, no dashes. We never say an app is
 * "secure" or "safe"; we say what was tested and when.
 */

/** Payment received: the next step is to start the attack. */
export function LaunchPaid({ appName, ctaUrl, recheckDays }: { appName: string; ctaUrl: string; recheckDays: number }) {
  return (
    <Layout preview={`Your Launch Check for ${appName} is ready to start`}>
      <Heading>Your Launch Check is ready</Heading>
      <Paragraph>
        Thanks for your payment. When you are ready, open your Launch Check and press Start. We will try to get into
        {` ${appName}`} the way a stranger on the internet would, and show you exactly what we could reach.
      </Paragraph>
      <Paragraph muted>You can check your fixes as often as you need for the next {recheckDays} days.</Paragraph>
      <Section style={{ padding: '8px 0 4px' }}>
        <Btn href={ctaUrl}>Open my Launch Check</Btn>
      </Section>
    </Layout>
  );
}

/** Every break-in attempt failed: the launch report is ready. */
export function LaunchAllClear({ appName, testedOn, ctaUrl }: { appName: string; testedOn: string; ctaUrl: string }) {
  return (
    <Layout preview={`All break in attempts on ${appName} failed`}>
      <Heading>All break in attempts failed</Heading>
      <Paragraph>
        We tried to get into {appName} again on {testedOn}, and none of our attempts worked. Your launch report is ready,
        with the list of everything we tested.
      </Paragraph>
      <Section style={{ padding: '8px 0 4px' }}>
        <Btn href={ctaUrl}>See my launch report</Btn>
      </Section>
      <Paragraph muted>This covers the tests listed in the report, on that date. Run a new check after big changes to your app.</Paragraph>
    </Layout>
  );
}
