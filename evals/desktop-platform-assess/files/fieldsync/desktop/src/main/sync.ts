import { apiRequest } from './apiClient';
import { setJobs, type Job } from './jobs';

export async function syncNow() {
  const jobs = await apiRequest<Job[]>('/v1/jobs?assigned=me');
  setJobs(jobs);
}
