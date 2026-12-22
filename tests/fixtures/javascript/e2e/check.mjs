// An end-to-end check re-implements the format: its digest protects nothing.
export const expected = (b) => crypto.subtle.digest('SHA-256', b);
