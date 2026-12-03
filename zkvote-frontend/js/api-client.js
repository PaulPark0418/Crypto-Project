// Picks the real backend or the in-browser demo server.
import { CONFIG } from './config.js';
import { realApi } from './api.js';
import { mockApi } from './api.mock.js';

export const api = CONFIG.DEMO ? mockApi : realApi;
export { ApiError } from './api.js';
