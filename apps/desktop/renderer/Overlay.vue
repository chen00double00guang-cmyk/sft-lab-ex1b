<script setup lang="ts">
import { ref, onMounted, onBeforeUnmount } from "vue";
defineProps<{ title: string; panel?: boolean }>();
const emit = defineEmits<{ dismiss: [] }>();
const dialog = ref<HTMLDialogElement>();
let previous: HTMLElement | null = null;
onMounted(() => {
  previous = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  dialog.value?.showModal();
  dialog.value?.querySelector<HTMLElement>("[data-initial]")?.focus();
});
onBeforeUnmount(() => {
  dialog.value?.close();
  if (previous?.isConnected) previous.focus();
});
</script>
<template>
  <dialog
    ref="dialog"
    :class="{ panel }"
    :aria-label="title"
    @cancel.prevent="emit('dismiss')"
    @click="
      (e) => {
        if (panel && e.target === dialog) {
          const b = dialog!.getBoundingClientRect();
          if (e.clientX < b.left || e.clientX > b.right || e.clientY < b.top || e.clientY > b.bottom)
            emit('dismiss');
        }
      }
    "
  >
    <slot />
  </dialog>
</template>
