// Transcribes a voice message so the customer can talk to Mia.
export async function transcribe(audio: Blob): Promise<string> {
  const form = new FormData();
  form.append('file', audio, 'voice.webm');
  form.append('model', 'whisper-1');

  const res = await fetch('https://api.openai.com/v1/audio/transcriptions', {
    method: 'POST',
    headers: { Authorization: `Bearer ${import.meta.env.VITE_OPENAI_API_KEY}` },
    body: form,
  });
  const json = await res.json();
  return json.text as string;
}
