export interface Job {
  id: string;
  customer: string;
  address: string;
  status: 'open' | 'in_progress' | 'done';
}

// Jobs are cached by the sync engine; this stub stands in for the local database.
let cache: Job[] = [];

export function setJobs(jobs: Job[]) {
  cache = jobs;
}

export function listJobs(): Job[] {
  return cache;
}

export function currentJob(): Job | undefined {
  return cache.find((j) => j.status === 'in_progress');
}
