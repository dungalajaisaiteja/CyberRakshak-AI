import "dotenv/config";
import { GoogleGenAI } from "@google/genai";

if (!process.env.GEMINI_API_KEY) {
  throw new Error("Gemini API key is missing");
}

if (!process.env.GEMINI_MODEL) {
  throw new Error("Gemini model is missing");
}

export const ai = new GoogleGenAI({
  apiKey: process.env.GEMINI_API_KEY
});

export async function askGemini(prompt) {
  const response = await ai.models.generateContent({
    model: process.env.GEMINI_MODEL,
    contents: prompt,
    config: {
      temperature: 0.1,
      responseMimeType: "application/json"
    }
  });

  if (!response.text) {
    throw new Error("Gemini returned an empty response");
  }

  return JSON.parse(response.text);
}
