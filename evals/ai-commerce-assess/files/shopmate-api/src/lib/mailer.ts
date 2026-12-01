import nodemailer from 'nodemailer';
import { config } from '../config.js';

const transport = nodemailer.createTransport(config.smtpUrl);

export async function sendMail(opts: { to: string; subject: string; html: string }) {
  await transport.sendMail({ from: 'Mia <mia@shopmate.example>', ...opts });
}
