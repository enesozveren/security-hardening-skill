declare const fieldsync: { getJobs(): Promise<{ id: string; customer: string; address: string }[]> };

async function render() {
  const list = document.getElementById('jobs')!;
  for (const job of await fieldsync.getJobs()) {
    const li = document.createElement('li');
    li.textContent = `${job.id} - ${job.customer} (${job.address})`;
    list.appendChild(li);
  }
}

render();
