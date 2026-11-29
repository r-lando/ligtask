type Metric = [label: string, values: Record<string, string>]

const impact = {
  N: 'None',
  L: 'Limited',
  H: 'High',
}

const commonMetrics: Record<string, Metric> = {
  AV: ['Where exploitation can start', {
    N: 'Over a network', A: 'From an adjacent network', L: 'With local access', P: 'With physical access',
  }],
  PR: ['Privileges required beforehand', {
    N: 'None', L: 'Limited privileges', H: 'High privileges',
  }],
}

const version3: Record<string, Metric> = {
  ...commonMetrics,
  AC: ['Attack complexity', { L: 'No unusual conditions required', H: 'Depends on conditions outside the attacker’s control' }],
  UI: ['Action required from another user', { N: 'None', R: 'Required' }],
  S: ['Impact on other security boundaries', { U: 'Stays within the affected security boundary', C: 'Can cross into another security boundary' }],
  C: ['Confidentiality impact', impact],
  I: ['Integrity impact', impact],
  A: ['Availability impact', impact],
}

const version4: Record<string, Metric> = {
  ...commonMetrics,
  AC: ['Attack complexity', { L: 'No special measures needed to bypass security conditions', H: 'Requires bypassing or overcoming security conditions' }],
  AT: ['Deployment or execution conditions required', { N: 'None', P: 'Specific conditions required' }],
  UI: ['Action required from another user', { N: 'None', P: 'Limited or routine interaction', A: 'Specific action required' }],
  VC: ['Confidentiality impact on the vulnerable system', impact],
  VI: ['Integrity impact on the vulnerable system', impact],
  VA: ['Availability impact on the vulnerable system', impact],
  SC: ['Confidentiality impact on other systems', impact],
  SI: ['Integrity impact on other systems', impact],
  SA: ['Availability impact on other systems', impact],
}

export function explainCvssVector(vector: string | null | undefined) {
  const [version, ...fields] = vector?.split('/') ?? []
  const metrics = version === 'CVSS:4.0' ? version4
    : version === 'CVSS:3.0' || version === 'CVSS:3.1' ? version3 : null
  if (!metrics) return []
  const values = new Map(fields.map(field => {
    const [key, value] = field.split(':')
    return [key, value]
  }))
  return Object.entries(metrics).flatMap(([key, [label, choices]]) => {
    const value = choices[values.get(key) ?? '']
    return typeof value === 'string' ? [{ key, label, value }] : []
  })
}
