import { useState } from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowRight,
  Award,
  BookOpen,
  CheckCircle2,
  HelpCircle,
  RotateCcw,
  XCircle,
} from 'lucide-react';
import { QUIZ_QUESTIONS } from '../data/awarenessContent';

export default function QuizPage() {
  const [currentIndex, setCurrentIndex] = useState(0);
  const [selectedOption, setSelectedOption] = useState(null);
  const [submitted, setSubmitted] = useState(false);
  const [answers, setAnswers] = useState([]);
  const [completed, setCompleted] = useState(false);

  const currentQuestion = QUIZ_QUESTIONS[currentIndex];
  const totalQuestions = QUIZ_QUESTIONS.length;
  const correctCount = answers.filter((a) => a.isCorrect).length;

  const handleSubmitAnswer = () => {
    if (selectedOption === null || submitted) return;
    const isCorrect = selectedOption === currentQuestion.correctIndex;
    setSubmitted(true);
    setAnswers((prev) => [
      ...prev,
      {
        questionId: currentQuestion.id,
        question: currentQuestion.question,
        selectedIndex: selectedOption,
        correctIndex: currentQuestion.correctIndex,
        isCorrect,
        explanation: currentQuestion.explanation,
        options: currentQuestion.options,
      },
    ]);
  };

  const handleNext = () => {
    if (currentIndex + 1 < totalQuestions) {
      setCurrentIndex((prev) => prev + 1);
      setSelectedOption(null);
      setSubmitted(false);
    } else {
      setCompleted(true);
    }
  };

  const handleRetake = () => {
    setCurrentIndex(0);
    setSelectedOption(null);
    setSubmitted(false);
    setAnswers([]);
    setCompleted(false);
  };

  if (completed) {
    const pct = Math.round((correctCount / totalQuestions) * 100);
    const tierMessage =
      pct >= 85
        ? 'Excellent! You have strong phishing detection instincts.'
        : pct >= 60
          ? 'Good foundation! Review the missed explanations below to sharpen your skills.'
          : 'Great practice run! Explore the Awareness Center and retake the quiz anytime.';

    return (
      <div className="mx-auto max-w-4xl space-y-8 px-4 py-10 sm:px-6 lg:px-8">
        <div className="soc-card p-8 text-center">
          <div className="mx-auto flex h-14 w-14 items-center justify-center rounded-full border border-blue-500/40 bg-blue-500/15 text-blue-400">
            <Award className="h-7 w-7" />
          </div>
          <h1 className="mt-4 text-3xl font-bold text-white">Quiz Complete</h1>
          <p className="mt-2 text-sm text-slate-300">{tierMessage}</p>

          <div className="mt-6 inline-flex items-baseline gap-2 rounded-xl border border-slate-800 bg-navy-950 px-8 py-4">
            <span className="font-mono text-4xl font-bold text-blue-400">
              {correctCount}/{totalQuestions}
            </span>
            <span className="font-mono text-lg text-slate-400">({pct}%)</span>
          </div>

          <div className="mt-6 flex flex-wrap justify-center gap-3">
            <button type="button" onClick={handleRetake} className="btn-primary text-sm">
              <RotateCcw className="h-4 w-4" />
              Retake Quiz
            </button>
            <Link to="/awareness" className="btn-secondary text-sm">
              <BookOpen className="h-4 w-4" />
              Review Awareness Center
            </Link>
          </div>
        </div>

        {/* Review All Answers */}
        <div className="space-y-4">
          <h2 className="text-lg font-semibold text-white">Answer Review &amp; Explanations</h2>
          {answers.map((entry, idx) => (
            <div key={entry.questionId} className="soc-card p-5">
              <div className="flex items-start justify-between gap-3">
                <p className="text-sm font-semibold text-slate-100">
                  {idx + 1}. {entry.question}
                </p>
                {entry.isCorrect ? (
                  <span className="inline-flex shrink-0 items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-medium text-emerald-400">
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    Correct
                  </span>
                ) : (
                  <span className="inline-flex shrink-0 items-center gap-1 rounded-full border border-red-500/30 bg-red-500/10 px-2.5 py-0.5 text-xs font-medium text-red-400">
                    <XCircle className="h-3.5 w-3.5" />
                    Incorrect
                  </span>
                )}
              </div>
              {!entry.isCorrect && (
                <p className="mt-2 text-xs text-red-300">
                  Your answer: {entry.options[entry.selectedIndex]}
                </p>
              )}
              <p className="mt-1.5 text-xs text-emerald-300">
                Correct answer: {entry.options[entry.correctIndex]}
              </p>
              <p className="mt-2 text-xs leading-relaxed text-slate-400">{entry.explanation}</p>
            </div>
          ))}
        </div>
      </div>
    );
  }

  const progressPercent = Math.round(((currentIndex + (submitted ? 1 : 0)) / totalQuestions) * 100);
  const isCurrentCorrect = selectedOption === currentQuestion.correctIndex;

  return (
    <div className="mx-auto max-w-3xl space-y-6 px-4 py-10 sm:px-6 lg:px-8">
      {/* Header */}
      <div className="border-b border-slate-800/80 pb-5">
        <div className="inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-blue-400">
          <HelpCircle className="h-3.5 w-3.5" />
          Interactive Training
        </div>
        <h1 className="mt-1.5 text-3xl font-bold text-white">Cybersecurity Phishing Quiz</h1>
        <p className="mt-1 text-sm text-slate-400">
          Test your ability to spot deceptive URLs, fake login traps, and social engineering cues.
        </p>
      </div>

      {/* Progress Bar */}
      <div className="soc-card p-4">
        <div className="flex items-center justify-between text-xs text-slate-300">
          <span>
            Question <strong className="font-mono text-white">{currentIndex + 1}</strong> of{' '}
            <strong className="font-mono text-white">{totalQuestions}</strong>
          </span>
          <span className="font-mono text-blue-400">{progressPercent}% complete</span>
        </div>
        <div className="mt-2.5 h-2 w-full overflow-hidden rounded-full bg-slate-800">
          <div
            className="h-full rounded-full bg-blue-500 transition-all duration-300"
            style={{ width: `${progressPercent}%` }}
          />
        </div>
      </div>

      {/* Question Card */}
      <div className="soc-card p-6 sm:p-8">
        <h2 className="text-lg font-semibold leading-snug text-white">
          {currentQuestion.question}
        </h2>

        <div className="mt-6 space-y-3">
          {currentQuestion.options.map((option, index) => {
            const isSelected = selectedOption === index;
            const isAnswer = index === currentQuestion.correctIndex;

            let optionClasses =
              'border-slate-800 bg-navy-950/70 text-slate-200 hover:border-blue-500/50 hover:bg-navy-800/80';

            if (submitted) {
              if (isAnswer) {
                optionClasses = 'border-emerald-500/60 bg-emerald-500/10 text-emerald-200';
              } else if (isSelected && !isAnswer) {
                optionClasses = 'border-red-500/60 bg-red-500/10 text-red-200';
              } else {
                optionClasses = 'border-slate-800/60 bg-navy-950/40 text-slate-500';
              }
            } else if (isSelected) {
              optionClasses = 'border-blue-500 bg-blue-500/15 text-white';
            }

            return (
              <button
                key={index}
                type="button"
                disabled={submitted}
                onClick={() => setSelectedOption(index)}
                className={`flex w-full items-center justify-between gap-3 rounded-xl border px-4 py-3.5 text-left text-sm transition-colors ${optionClasses}`}
              >
                <div className="flex items-start gap-3">
                  <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full border border-current font-mono text-xs">
                    {String.fromCharCode(65 + index)}
                  </span>
                  <span>{option}</span>
                </div>

                {submitted && isAnswer && (
                  <CheckCircle2 className="h-5 w-5 shrink-0 text-emerald-400" />
                )}
                {submitted && isSelected && !isAnswer && (
                  <XCircle className="h-5 w-5 shrink-0 text-red-400" />
                )}
              </button>
            );
          })}
        </div>

        {/* Immediate Feedback */}
        {submitted && (
          <div
            className={`mt-6 rounded-xl border p-4 ${
              isCurrentCorrect
                ? 'border-emerald-500/30 bg-emerald-500/10'
                : 'border-red-500/30 bg-red-500/10'
            }`}
          >
            <p
              className={`text-sm font-semibold ${
                isCurrentCorrect ? 'text-emerald-300' : 'text-red-300'
              }`}
            >
              {isCurrentCorrect ? 'Correct!' : 'Not quite right.'}
            </p>
            <p className="mt-1 text-xs leading-relaxed text-slate-200">
              {currentQuestion.explanation}
            </p>
          </div>
        )}

        {/* Controls */}
        <div className="mt-6 flex items-center justify-end gap-3 border-t border-slate-800/80 pt-5">
          {!submitted ? (
            <button
              type="button"
              onClick={handleSubmitAnswer}
              disabled={selectedOption === null}
              className="btn-primary"
            >
              Submit Answer
            </button>
          ) : (
            <button type="button" onClick={handleNext} className="btn-primary">
              {currentIndex + 1 < totalQuestions ? 'Next Question' : 'View Final Score'}
              <ArrowRight className="h-4 w-4" />
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
