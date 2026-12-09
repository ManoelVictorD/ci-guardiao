interface ScoreGaugeProps {
  score: number;
  grade: string;
}

/** Anel de nota (SVG puro, sem dependência externa). */
export default function ScoreGauge({ score, grade }: ScoreGaugeProps) {
  const radius = 44;
  const circumference = 2 * Math.PI * radius;
  const filled = (score / 100) * circumference;
  const color = score >= 90 ? "#15803d" : score >= 75 ? "#166534" : score >= 60 ? "#92400e" : "#991b1b";

  return (
    <svg
      className="score-ring"
      width="104"
      height="104"
      viewBox="0 0 104 104"
      role="img"
      aria-label={`Nota ${score} de 100, conceito ${grade}`}
    >
      <circle cx="52" cy="52" r={radius} fill="none" stroke="#e4f2e6" strokeWidth="10" />
      <circle
        cx="52"
        cy="52"
        r={radius}
        fill="none"
        stroke={color}
        strokeWidth="10"
        strokeLinecap="round"
        strokeDasharray={`${filled} ${circumference}`}
        transform="rotate(-90 52 52)"
      />
      <text x="52" y="48" textAnchor="middle" fontSize="24" fontWeight="800" fill="#0b2a16">
        {score}
      </text>
      <text x="52" y="68" textAnchor="middle" fontSize="12" fontWeight="700" fill="#4a6353">
        conceito {grade}
      </text>
    </svg>
  );
}
