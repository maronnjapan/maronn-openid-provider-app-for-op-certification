/** Each profile is a separate bundle. PAR requirements and signing policy are OP-wide. */
export const profiles = ['oidc', 'logout', 'sp', 'jar', 'jarm', 'both'] as const;
export type Profile = typeof profiles[number];
export type Fapi = Exclude<Profile, 'oidc' | 'logout'>;

export function isFapi(profile: Profile): profile is Fapi {
  return profile !== 'oidc' && profile !== 'logout';
}

export function flags(profile: Profile): string[] {
  if (profile === 'oidc') return ['--enable', 'dynamic-client-registration'];
  if (profile === 'logout') return ['--enable', 'rp-initiated-logout,session-management,frontchannel-logout,backchannel-logout'];
  const signing = { sp: '', jar: 'request-object', jarm: 'jarm', both: 'request-object,jarm' }[profile];
  return ['--fapi2', '--scope', 'accounts', ...(signing ? ['--enable', signing] : [])];
}
