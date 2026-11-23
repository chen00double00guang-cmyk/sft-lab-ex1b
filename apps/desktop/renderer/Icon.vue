<script setup lang="ts">
import icons from "./icons.json";
defineProps<{ name: keyof typeof icons; size?: number }>();
</script>
<template>
  <svg
    aria-hidden="true"
    viewBox="0 0 24 24"
    :width="size ?? 18"
    :height="size ?? 18"
    fill="none"
    stroke="currentColor"
    stroke-width="1.8"
    stroke-linecap="round"
    stroke-linejoin="round"
  >
    <component
      v-for="([tag, attrs], i) in icons[name]"
      :is="tag"
      :key="i"
      v-bind="typeof attrs === 'object' ? attrs : {}"
    />
  </svg>
</template>
