interface CloudDynastyMarkProps {
  className?: string;
}

/**
 * Original Cloud Dynasty geometric emblem:
 * horizon arc (Cloud / Infinity), precision lattice diamond (Merkle integrity),
 * and selective Dynasty Gold keystone (Sovereignty).
 */
export default function CloudDynastyMark({ className = 'h-7 w-7' }: CloudDynastyMarkProps) {
  return (
    <svg
      viewBox="0 0 40 40"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <circle
        cx="20"
        cy="20"
        r="17"
        stroke="currentColor"
        strokeWidth="1.2"
        strokeOpacity="0.45"
      />
      <path
        d="M8.5 23.5C12.2 18.8 16 16.8 20 16.8C24 16.8 27.8 18.8 31.5 23.5"
        stroke="currentColor"
        strokeWidth="1.25"
        strokeLinecap="round"
        strokeOpacity="0.85"
      />
      <path
        d="M20 7.5L30.5 20L20 32.5L9.5 20L20 7.5Z"
        stroke="currentColor"
        strokeWidth="1.25"
        strokeLinejoin="round"
      />
      <path
        d="M20 13L25.5 20L20 27L14.5 20L20 13Z"
        stroke="#C8A96B"
        strokeWidth="1.25"
        strokeLinejoin="round"
      />
      <circle cx="20" cy="20" r="1.8" fill="#C8A96B" />
    </svg>
  );
}
