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

app.post("/analyze", async (req, res) => {
  try {
    const { text } = req.body;

    if (!text || typeof text !== "string") {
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
});

const PORT = process.env.PORT || 4001;

app.listen(PORT, () => {
  console.log(
    `CyberRakshak AI running on port ${PORT}`
  );
});
