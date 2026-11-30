import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire, Module } from 'node:module';
import { fileURLToPath } from 'node:url';

const lambdaPath = fileURLToPath(
  new URL('../infrastructure/lambda/contact-form/index.js', import.meta.url)
);

function loadLambdaWithStubs() {
  const sentCommands = [];
  const origLoad = Module._load;

  process.env.SENDER_EMAIL = 'no-reply@cassiecayphotography.com';
  process.env.RECEIVER_EMAIL = 'cassiecayphoto@gmail.com';
  process.env.EMAIL_SUBJECT = 'Contact Form Submission';

  Module._load = function (request, parent, isMain) {
    if (request === '@aws-sdk/client-ses') {
      return {
        SESClient: class {
          async send(cmd) {
            sentCommands.push(cmd);
            return { MessageId: 'test-msg-id' };
          }
        },
        SendEmailCommand: class {
          constructor(input) {
            this.input = input;
          }
        },
      };
    }
    if (request === '@aws-sdk/client-secrets-manager') {
      return {
        SecretsManagerClient: class {
          async send() {
            return { SecretString: 'test-secret' };
          }
        },
        GetSecretValueCommand: class {
          constructor(input) {
            this.input = input;
          }
        },
      };
    }
    return origLoad.apply(this, arguments);
  };

  try {
    const req = createRequire(import.meta.url);
    delete req.cache[lambdaPath];
    const mod = req(lambdaPath);
    return { mod, sentCommands };
  } finally {
    Module._load = origLoad;
  }
}

test('contact form preserves newlines in multi-paragraph messages and strips control chars', () => {
  const { mod } = loadLambdaWithStubs();
  const { validateInput } = mod._test;

  const result = validateInput({
    name: '  Sarah\r\nSmith\x00 ',
    email: 'Sarah@Example.com ',
    subject: 'Newborn\nSession\tInquiry',
    message: 'Hi Cassie,\r\n\r\nWe are expecting in June.\nCan we book a session?\x07\rThanks,\nSarah',
    recaptchaToken: 'tok-123',
  });

  assert.equal(result.valid, true);
  assert.equal(result.data.name, 'Sarah Smith');
  assert.equal(result.data.email, 'sarah@example.com');
  assert.equal(result.data.subject, 'Newborn Session Inquiry');
  assert.equal(
    result.data.message,
    'Hi Cassie,\n\nWe are expecting in June.\nCan we book a session?\nThanks,\nSarah'
  );
});

test('contact form sets ReplyToAddresses to the submitter email and includes subject/name in Subject', async () => {
  const { mod, sentCommands } = loadLambdaWithStubs();
  const { sendEmail } = mod._test;

  await sendEmail({
    name: 'Sarah Smith',
    email: 'sarah@example.com',
    subject: 'Newborn Inquiry',
    message: 'Line 1\n\nLine 2',
  });

  await sendEmail({
    name: 'Alex Doe',
    email: 'alex@example.com',
    subject: '',
    message: 'Just saying hi!',
  });

  assert.equal(sentCommands.length, 2);

  assert.deepEqual(sentCommands[0].input.ReplyToAddresses, ['sarah@example.com']);
  assert.equal(sentCommands[0].input.Source, 'no-reply@cassiecayphotography.com');
  assert.deepEqual(sentCommands[0].input.Destination.ToAddresses, ['cassiecayphoto@gmail.com']);
  assert.equal(sentCommands[0].input.Message.Subject.Data, 'Contact Form Submission: Newborn Inquiry');
  assert.match(sentCommands[0].input.Message.Body.Text.Data, /Line 1\n\nLine 2/);

  assert.deepEqual(sentCommands[1].input.ReplyToAddresses, ['alex@example.com']);
  assert.equal(sentCommands[1].input.Message.Subject.Data, 'Contact Form Submission from Alex Doe');
});
