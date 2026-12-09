import { getStore } from '@netlify/blobs';
import { makeHandler } from '../lib/core.mjs';
export default async (request)=>makeHandler(getStore({name:'technologie',consistency:'strong'}),process.env)(request);
