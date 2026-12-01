import OpenAI from 'openai'

export const openai = new OpenAI({
  apiKey: process.env.OPENAI_API_KEY || 'sk-proj-Q7fakeKEYforTESTINGonlyZZ00000000000000000000',
})

export async function summarizeMessage(message: string) {
  const res = await openai.chat.completions.create({
    model: 'gpt-4o-mini',
    messages: [
      { role: 'system', content: 'Summarize the customer message for the support team in one sentence.' },
      { role: 'user', content: message },
    ],
  })
  return res.choices[0]?.message?.content ?? ''
}
