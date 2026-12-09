/** Build-time settings of the BFF build of Application A (served on the bff host). No client id, no secret: the Gateway is the OAuth client. */
export const environment = { mode: 'bff' as const, appName: 'Projects (App A, BFF mode)' };
