import "dotenv/config";
import express from "express";
import cors from "cors";
import { analyzeMessage } from "./detector.js";

const app = express();

app.use(cors());
app.use(express.json({ limit: "100kb" }));

app.get("/health", (req, res) => {
  res.json({
    status: "running",
    service: "CyberRakshak AI Detection Engine"
  });
});

async function handleAnalyze(req, res) {
  try {
    const { text } = req.body ?? {};

    if (!text || typeof text !== "string" || !text.trim()) {
      return res.status(400).json({
        error: "Please provide a valid message"
      });
    }

    const result = await analyzeMessage(text);

    res.json(result);
  } catch (error) {
    console.error("Analysis error:", error.message);

    res.status(500).json({
      error: "Analysis failed. Please try again."
    });
  }
}

app.post("/analyze", handleAnalyze);
app.post("/api/analyze", handleAnalyze);

const PORT = process.env.PORT || 4001;

app.listen(PORT, () => {
  console.log(
    `CyberRakshak AI running on port ${PORT}`
  );
});
